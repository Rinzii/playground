import gzip
import tarfile
import tempfile
from pathlib import Path

from . import design, isolate, postimage
from .fetch import get_archive


def patches(stream, upstream):
    changes = list(postimage.series(stream, upstream))
    stream.seek(0)
    if not any(body is None for _, body, _ in changes):
        return changes

    with tarfile.open(fileobj=stream) as tree:
        files = {m.name.removeprefix("./"): m for m in tree if m.isfile()}
        series = files.get("debian/patches/series")
        if series:
            for row in tree.extractfile(series).read().splitlines():
                fields = row.split()
                if len(fields) != 1 or row.lstrip().startswith(b"#"):
                    continue

                name = fields[0].decode("utf-8", "surrogateescape").removeprefix("./")
                prefix, marker, _ = name.partition("#")
                item = files.get("debian/patches/" + name)
                if marker and item and changes.count((prefix, None, 1)) == 1:
                    changes[changes.index((prefix, None, 1))] = name, tree.extractfile(item).read(), 1

    stream.seek(0)
    return changes


def unpack(job, root, sandbox):
    source = root / "src"
    source.mkdir()
    changes = []
    size = 0
    for name, checksum, length in sorted(job[2], key=lambda f: (".debian.tar." in f[0], ".orig-" in f[0])):
        with get_archive(name, checksum, length) as stream:
            if name.endswith(".diff.gz"):
                with gzip.GzipFile(fileobj=stream, mode="rb") as diff:
                    changes = [(name, diff.read(), 1)]

                continue

            packaging = ".debian.tar." in name
            if packaging:
                changes = patches(stream, next((f for f in job[2] if ".orig.tar." in f[0]), None))
                if (source / "debian").is_dir():
                    (source / "debian").rename(root / "upstream-debian")

            target = source
            if ".orig-" in name:
                target = source / name.rpartition(".orig-")[2].split(".tar.")[0]

            with tarfile.open(fileobj=stream) as tree:
                size += sum(m.size for m in tree)
                if size > 800_000_000:
                    raise ValueError("unpacked_size_limit")

                if (root / "SRC").exists():
                    names = {m.name for m in tree if not m.isdir()}
                    if len(names) != len({name.casefold() for name in names}):
                        raise ValueError("case_collisions")

                roots = {Path(m.name).parts[0] for m in tree if Path(m.name).parts}
                if "/" in roots or ".." in roots:
                    raise ValueError("invalid_archive_root")

                nested = not packaging and len(roots) == 1 and any(len(Path(m.name).parts) > 1 for m in tree)
                with tempfile.TemporaryDirectory(dir=root) as staging:
                    tree.extractall(staging, filter="data")
                    original = Path(staging) / next(iter(roots)) if nested else Path(staging)
                    if not original.resolve().is_relative_to(staging) or not target.resolve().is_relative_to(source):
                        raise ValueError("invalid_source_root")

                    if nested and any(m.issym() and not (Path(staging) / m.name).resolve().is_relative_to(original)
                                      for m in tree):
                        raise ValueError("invalid_archive_link")

                    for item in original.iterdir():
                        dest = target / item.name
                        if not dest.resolve().is_relative_to(source.resolve()):
                            raise ValueError("invalid_archive_path")

                    target.mkdir(parents=True, exist_ok=True)
                    if any((target / item.name).exists() or (target / item.name).is_symlink() for item in original.iterdir()):
                        raise ValueError("overlapping_archives")

                    for item in original.iterdir():
                        item.rename(target / item.name)

    for name, body, strip in changes:
        if body is None:
            raise ValueError("missing_patch " + name)

        if not body:
            continue

        status, _ = isolate.execute(sandbox, source, ["patch", "-f", f"-p{strip}"], design.LIMITS["patch"], body)
        if status:
            raise ValueError("patch_failed " + name)

    return source
