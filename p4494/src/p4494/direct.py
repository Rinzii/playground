import gzip
import hashlib
import tarfile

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


def recover(job, targets):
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

    series = postimage.prepare(changes)
    patched = series.wanted.intersection(targets)
    base = {}
    for archive in archives:
        name = archive[0]
        if name.endswith(".diff.gz"):
            continue

        component = name.rpartition(".orig-")[2].split(".tar.")[0] + "/" if ".orig-" in name else ""
        with fetch.get_archive(*archive) as stream, tarfile.open(fileobj=stream, stream=True) as tree:
            for path, body in census.members(tree, package, component, series.wanted, archive != packaging):
                if path in series.wanted:
                    if patched and body is not None:
                        base[path] = body
                elif path in targets:
                    yield path, body

    if patched:
        images, _ = series.apply(base)
        for path, body in images.items():
            if path in patched:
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


def files(job, expected):
    if not expected:
        return

    missing = set(expected)
    with fetch.package():
        for path, body in recover(job, expected):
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
