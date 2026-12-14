import collections
import gzip
import hashlib
import io
import shutil
import tarfile
import tempfile
from pathlib import Path

from . import census, fetch, postimage, study


def expected(scan):
    targets = {}
    for entry in scan["entries"]:
        if len(entry) <= 3:
            continue

        path, digest, _, tier, _, total, count, _, _ = entry
        if not 0 <= count <= total or (tier == "direct") != bool(count):
            raise ValueError(f"Inconsistent direct count for {path}")

        if count:
            if targets.setdefault(path, (digest, count)) != (digest, count):
                raise ValueError(f"Conflicting direct entries for {path}")

    return targets


def header(path):
    return path.lower().endswith((".h", ".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tpp", ".tcc", ".inl", ".icc",
                                  ".txx", ".inc", ".def", ".cuh", ".ixx")) or census.scope(path) == "bare"


def header_patches(changes, gaps):
    series = postimage.Series()
    blocked = set()
    for change in changes:
        patch = postimage.prepare([change])
        series.wanted.update(patch.wanted)
        series.edits.extend(patch.edits)
        if patch.issues:
            gaps["patch_issues"] += len(patch.issues)

        name, blob, *level = change
        if not blob:
            continue

        strip = level[0] if level else int(not name.endswith(" -p0"))
        rows = blob.removesuffix(b"\n").split(b"\n")
        paths = set()
        i = 0
        try:
            while i + 1 < len(rows):
                row, following = rows[i:i + 2]
                i += 1
                if row.startswith((b"rename from ", b"copy from ")):
                    old = postimage.filename(row.partition(b" from ")[2], 0)
                    new = postimage.filename(following.partition(b" to ")[2], 0)
                    action = "rename" if row.startswith(b"rename") else "copy"
                    if not census.scope(old) and not census.scope(new) and (header(old) or header(new)):
                        series.wanted.update((old, new))
                        series.edits.append((name, old, new, action, []))

                    i += 1
                    continue

                if not row.startswith(b"--- ") or not following.startswith(b"+++ "):
                    continue

                old, new = (postimage.filename(field[4:], strip) for field in (row, following))
                i += 1
                paths = {path for path in (old, new) if path and header(path)}
                link = b"new file mode 120000" in rows[max(0, i - 6):i - 2]
                hunks = []
                while i < len(rows) and rows[i].startswith(b"@@ "):
                    edit, i = postimage.hunk(rows, i)
                    hunks.append(edit)

                if not paths:
                    continue

                if not hunks:
                    raise ValueError("Missing header hunks")

                if any(path and census.scope(path) for path in (old, new)):
                    continue

                series.wanted.update(paths)
                series.edits.append((name, old, new, "link" if link else "edit", hunks))
        except (ValueError, IndexError):
            blocked.update(paths)
            gaps["header_patch_parse"] += 1

    return series, blocked


def save_header(folder, path, stream, gaps):
    parts = path.split("/")
    if len(parts) > 256 or any(part in ("", ".", "..") for part in parts) or "\\" in path or ":" in parts[0] or "\0" in path:
        gaps["unsafe_path"] += 1
        return

    target = folder / path
    try:
        first = stream.read(8192)
        if b"\0" in first:
            gaps["binary"] += 1
            return

        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() or target.is_symlink():
            gaps["path_collision"] += 1
            return

        with tempfile.NamedTemporaryFile(dir=target.parent, delete_on_close=False) as stage:
            stage.write(first)
            shutil.copyfileobj(stream, stage, 256 << 10)
            stage.close()
            Path(stage.name).rename(target)
    except (OSError, UnicodeError, EOFError, tarfile.ReadError):
        gaps["header_io"] += 1


def members(tree, package, component, strip, wanted, prefix=""):
    gcc = package.partition("/")[2].startswith("gcc-")
    for member in tree:
        name = member.name.removeprefix("./")
        bundle = package in census.BUNDLES and name.endswith(census.TARBALLS) and name.count("/") <= 1
        if member.isfile() and ((gcc and name.endswith(".tar.xz")) or bundle):
            with tarfile.open(fileobj=tree.extractfile(member), stream=True) as inner:
                yield from members(inner, "", "", False, wanted, name + "/")

            continue

        raw = prefix + component + name
        stripped = component + name.partition("/")[2]
        path = stripped if strip and stripped in wanted and raw not in wanted else raw
        if member.isfile() or member.issym() or member.islnk():
            yield raw, path, tree, member


def recover(job, targets, headers=None, gaps=None, locations=None):
    package, _, archives = job
    upstream = next((a for a in archives if ".orig.tar." in a[0]), None)
    packaging = next((a for a in archives if a[0].endswith(".diff.gz") or ".debian.tar." in a[0]), None)
    changes = []
    if packaging:
        with fetch.get_archive(*packaging) as source:
            if packaging[0].endswith(".diff.gz"):
                changes = [(packaging[0], gzip.decompress(source.read()))]
            else:
                changes = list(postimage.series(source, upstream))

    series, blocked = header_patches(changes, gaps) if headers is not None else (postimage.prepare(changes), set())
    patched = series.wanted.intersection(targets)
    if headers is not None:
        patched.update(path for path in series.wanted if header(path))

    if locations is None:
        locations = {}

    roots = collections.defaultdict(set)
    base = {}
    for archive in archives:
        name = archive[0]
        if name.endswith(".diff.gz"):
            continue

        component = name.rpartition(".orig-")[2].split(".tar.")[0] + "/" if ".orig-" in name else ""
        with fetch.get_archive(*archive) as source, tarfile.open(fileobj=source, stream=True) as tree:
            for raw, path, owner, member in members(tree, package, component, archive != packaging, series.wanted):
                if headers is not None and archive != packaging and raw.startswith(component):
                    top, slash, _ = raw[len(component):].partition("/")
                    roots[component].add(top + slash if slash else "")

                keep = headers is not None and header(path) and path not in blocked and not (
                    blocked and archive != packaging and component + raw[len(component):].partition("/")[2] in blocked)
                if path not in targets and not keep and not (patched and path in series.wanted):
                    continue

                if not member.isfile():
                    if keep:
                        gaps["link"] += 1

                    if path in targets and path not in series.wanted:
                        yield path, None

                    continue

                stream = owner.extractfile(member)
                if path in series.wanted:
                    if patched:
                        base[path] = stream.read()
                        locations[path] = raw
                elif path in targets:
                    body = stream.read()
                    if keep:
                        save_header(headers, raw, io.BytesIO(body), gaps)

                    yield path, body
                elif keep:
                    save_header(headers, raw, stream, gaps)

    if patched:
        images, errors = series.apply(base)
        if headers is not None and (omitted := sum(header(path) for path in errors)):
            gaps["header_patch"] += omitted

        for path, body in images.items():
            if headers is not None and path not in locations and not path.startswith("debian/"):
                component = next((part for part in roots if part and path.startswith(part)), "")
                prefixes = roots[component]
                if len(prefixes) == 1:
                    prefix = component + next(iter(prefixes))
                    if not path.startswith(prefix):
                        locations[path] = prefix + path[len(component):]

            if headers is not None and header(path) and path not in blocked:
                save_header(headers, locations.get(path, path), io.BytesIO(body), gaps)

            if path in targets:
                yield path, body


def sites(body):
    if len(body) >= 1 << 32:
        raise ValueError("Direct file exceeds the unsigned lexer length")

    offsets = []

    def token(opening, dots, close):
        if dots != close:
            offsets.append(dots)

    study.lexer()(body, len(body), study.SITE(token))
    positions = []
    cursor = start = 0
    line = 1

    for offset in offsets:
        if not cursor <= offset < len(body):
            raise ValueError(f"Duplicate or invalid direct offset {offset}")

        breaks = body.count(b"\n", cursor, offset) + body.count(b"\r", cursor, offset) - body.count(b"\r\n", cursor, offset)
        if breaks:
            line += breaks
            start = max(body.rfind(b"\n", cursor, offset), body.rfind(b"\r", cursor, offset)) + 1

        positions.append((offset, line, offset - start + 1))
        cursor = offset + 1

    return positions


def verified(job, expected, headers, gaps, locations):
    missing = set(expected)
    with fetch.package():
        for path, body in recover(job, expected, headers, gaps, locations):
            digest, count = expected[path]
            if body is None or hashlib.sha256(body).hexdigest() != digest:
                raise ValueError(f"Direct file changed in {job[:2]}: {path}")

            if path not in missing:
                continue

            missing.remove(path)
            positions = sites(body)
            if not positions or len(positions) != count:
                raise ValueError(f"Direct count changed in {job[:2]}: {path}, {count} to {len(positions)}")

            yield path, digest, body, positions

    if missing:
        raise ValueError(f"Missing {len(missing)} direct files in {job[:2]} including {min(missing)}")


def files(job, expected, headers=None, gaps=None, locations=None):
    if not expected:
        return

    if gaps is None:
        gaps = collections.Counter()

    if headers is not None and (headers.is_symlink() or not headers.is_dir() or any(headers.iterdir())):
        gaps["unsafe_folder"] += 1
        headers = None

    if headers is None:
        yield from verified(job, expected, None, gaps, locations)
        return

    records = []
    with tempfile.TemporaryFile() as spool:
        for path, digest, body, positions in verified(job, expected, headers, gaps, locations):
            records.append((path, digest, len(body), positions))
            spool.write(body)

        spool.seek(0)
        for path, digest, size, positions in records:
            body = spool.read(size)
            if hashlib.sha256(body).hexdigest() != digest:
                raise ValueError(f"Staged direct file changed in {job[:2]}: {path}")

            yield path, digest, body, positions
