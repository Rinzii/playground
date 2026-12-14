import collections
import gzip
import http.client
import lzma
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

from . import deps, fetch, study


PACKAGES = "ca04d6cbbb5c6e2ca29bbb3747ccb3dc0fb964cbc6b7221a61da2abcb1cd14c4"
CONTENTS = "6fdd1ade2a35dc65d150012913110805b09c399a469ccbbbf499f76e2c2312e1"
SHARED = "f8c753caccadeb59bd594caec88d6380a558a9e3384cf0b264c39ce8718d8654"
MULTIARCH = "x86_64-linux-gnu"
ARCHIVE_BYTES = 430_000_000
SYSTEM = ("libc6-", "libc-dev", "linux-", "libstdc++", "libgcc-", "gcc-", "g++-", "libc++", "libclang-", "llvm-")


def indices():
    study.ROOT.mkdir(parents=True, exist_ok=True)
    packages = study.ROOT / "Packages.xz"
    contents = study.ROOT / "Contents-amd64.gz"
    shared = study.ROOT / "Contents-all.gz"
    study.download("dists/sid/main/binary-amd64/Packages.xz", packages, PACKAGES)
    study.download("dists/sid/main/Contents-amd64.gz", contents, CONTENTS)
    study.download("dists/sid/main/Contents-all.gz", shared, SHARED)
    return packages, contents, shared


def catalog():
    packages, *indices_by_arch = indices()
    counts = collections.Counter()
    for contents in indices_by_arch:
        with gzip.open(contents) as stream:
            for line in stream:
                if line.startswith(b"usr/include/"):
                    for owner in line.rsplit(None, 1)[1].split(b","):
                        counts[owner.rpartition(b"/")[2].decode()] += 1

    binaries = {}
    aliases = collections.defaultdict(set)
    fields = {}
    with lzma.open(packages) as stream:
        for line in stream:
            if line != b"\n":
                if line.startswith((b"Package: ", b"Depends: ", b"Provides: ", b"Filename: ", b"SHA256: ",
                                    b"Size: ")):
                    key, value = line.decode().strip().split(": ", 1)
                    fields[key] = value

                continue

            name = fields["Package"]
            if (name in counts or name.endswith("-dev")) and not name.startswith(SYSTEM):
                binaries[name] = fields
                for alias in fields.get("Provides", "").split(","):
                    if alias.strip():
                        aliases[alias.split()[0]].add(name)

            fields = {}

    return binaries, counts, {alias: next(iter(names)) for alias, names in aliases.items() if len(names) == 1}


def packages(depends, binaries, aliases):
    for group in depends.split(","):
        for choice in group.split("|"):
            fields = choice.split()
            if not fields:
                continue

            arch = choice.partition("[")[2].partition("]")[0].split()
            matches = any(tag.lstrip("!") in ("amd64", "any-amd64", "linux-any", "any") for tag in arch)
            if arch and matches == arch[0].startswith("!"):
                continue

            profiles = choice.rpartition(")")[2].split("<")[1:]
            if profiles and not any(all(term.startswith("!") for term in p.partition(">")[0].split()) for p in profiles):
                continue

            name, _, qualifier = fields[0].partition("(")[0].partition(":")
            if qualifier not in ("", "amd64", "any", "native"):
                continue

            if name not in binaries:
                name = aliases.get(name)

            if name in binaries:
                yield name
                break


def dependencies(depends, binaries, counts, aliases):
    queue = collections.deque((name, 0) for name in packages(depends, binaries, aliases))
    visited = set()
    while queue:
        name, depth = queue.popleft()
        if name in visited:
            continue

        visited.add(name)
        if name in counts:
            yield name, depth

        if depth < 4:
            queue.extend((dep, depth + 1) for dep in packages(binaries[name].get("Depends", ""), binaries, aliases))


def unpack(archive, folder, remaining):
    if archive.read(8) != b"!<arch>\n":
        raise ValueError("Not a Debian archive")

    while entry := archive.read(60):
        if entry[58:] != b"`\n":
            raise ValueError("Invalid ar entry")

        size = int(entry[48:58])
        if size < 0:
            raise ValueError("Invalid ar size")

        if entry.startswith(b"data.tar"):
            break

        archive.seek(size + size % 2, 1)
    else:
        raise ValueError("Missing Debian data archive")

    used = 0
    with tarfile.open(fileobj=archive, mode="r|*", bufsize=256 << 10, stream=True) as tree:
        for member in tree:
            name = member.name.removeprefix("./")
            if not member.isfile() or not name.startswith("usr/include/"):
                continue

            parts = name.split("/")[2:]
            if len(parts) > 128 or any(p in ("", ".", "..") or "\\" in p or ":" in p for p in parts):
                raise ValueError("Unsafe include path")

            used += ((member.size + 4095) // 4096 + 1) * 4096
            if used > remaining:
                raise ValueError("Header storage budget exceeded")

            target = folder.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with tree.extractfile(member) as source, target.open("xb") as stream:
                shutil.copyfileobj(source, stream, 256 << 10)

    if not used:
        raise ValueError("No regular headers")

    return used


def roots(folder):
    for base in (folder, folder / MULTIARCH):
        if not base.is_dir():
            continue

        yield base
        for path in sorted(base.iterdir()):
            if not path.is_dir():
                continue

            if path.name in ("qt5", "qt6"):
                yield path
                yield from sorted(module for module in path.glob("Qt*") if module.is_dir())
            elif path.name in ("eigen3", "opencv4", "SDL2", "SDL3", "freetype2", "cairo") or "-2." in path.name or "-3." in path.name:
                yield path


def prepare(jobs, folder):
    if not jobs:
        return {}

    binaries, counts, aliases = catalog()
    requests = deps.requirements([job for job, _ in jobs])
    selected = {key: dict(dependencies(depends, binaries, counts, aliases)) for key, (depends, _) in requests.items()}
    priority = collections.Counter()
    for needed in selected.values():
        for name, depth in needed.items():
            priority[name] += 16 >> depth

    installed = {}
    network = ARCHIVE_BYTES
    space = 1_800_000_000
    skipped = []
    for name in sorted(priority, key=lambda key: (-priority[key], int(binaries[key]["Size"]), key)):
        fields = binaries[name]
        size = int(fields["Size"])
        if size > min(network, 16 << 20) or counts[name] * 4096 > space:
            skipped.append(name)
            continue

        if not name[0].isalnum() or not all(c.isalnum() or c in "+.-" for c in name):
            raise ValueError("Invalid Debian binary package name")

        network -= size
        try:
            with tempfile.TemporaryDirectory(dir=folder) as staging:
                include = Path(staging) / "include"
                with fetch.get_archive(fields["Filename"], fields["SHA256"], size) as archive:
                    used = unpack(archive, include, space)

                paths = tuple(root.relative_to(include) for root in roots(include))
                include.rename(folder / name)
                installed[name] = tuple(folder / name / root for root in paths)
                space -= used
        except (OSError, ValueError, EOFError, lzma.LZMAError, tarfile.TarError, http.client.HTTPException) as error:
            print(f"Unavailable headers for {name}: {error}", file=sys.stderr, flush=True)

    print(f"Development headers {len(installed)}/{len(priority)}, requested {ARCHIVE_BYTES - network} bytes, "
          f"budget exclusions {sorted(skipped)}", file=sys.stderr, flush=True)
    return {key: tuple(path for name in needed for path in installed.get(name, ())) for key, needed in selected.items()}
