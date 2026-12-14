import codecs
import posixpath
import tarfile

from .census import scope
from .fetch import get_archive


def series(stream, upstream=None):
    patches = {}
    links = {}
    with tarfile.open(fileobj=stream, stream=True) as tree:
        for member in tree:
            path = member.name.removeprefix("./")
            if not path.startswith("debian/patches/"):
                continue

            if member.isfile():
                patches[path] = tree.extractfile(member).read()
            elif member.issym() or member.islnk():
                base = posixpath.dirname(path) if member.issym() else ""
                links[path] = posixpath.normpath(posixpath.join(base, member.linkname))

    def content(name):
        nonlocal upstream
        path = "debian/patches/" + name
        seen = set()
        while path in links:
            if path in seen:
                return None

            seen.add(path)
            path = links[path]

        if seen and path not in patches and upstream:
            targets = set(links.values()) - patches.keys()
            with get_archive(*upstream) as source, tarfile.open(fileobj=source, stream=True) as tree:
                for member in tree:
                    target = member.name.removeprefix("./").partition("/")[2]
                    if member.isfile() and target in targets:
                        patches[target] = tree.extractfile(member).read()

            upstream = None

        return patches.get(path)

    listing = content("series")
    if listing is None and "debian/patches/series" in links:
        yield "series", None, 1

    for row in (listing or b"").splitlines():
        fields = row.partition(b"#")[0].split()
        if not fields:
            continue

        name = fields[0].decode("utf-8", "surrogateescape").removeprefix("./")
        options = b"".join(fields[1:])
        if not options:
            yield name, content(name), 1
        elif options.startswith(b"-p") and options[2:].isdigit():
            yield name, content(name), int(options[2:])
        else:
            yield name + " (unknown options)", None, 1


def filename(field, strip):
    name = field.partition(b"\t")[0].strip()
    if name.startswith(b'"') and name.endswith(b'"'):
        name = codecs.escape_decode(name[1:-1])[0]
    else:
        fields = name.split()
        for date, clock in zip(fields[1:], fields[2:]):
            if len(date) == 10 and date[4:5] == date[7:8] == b"-" and clock[2:3] == clock[5:6] == b":":
                name = name.rpartition(date)[0].rstrip()
                break

    if name == b"/dev/null":
        return None

    parts = name.decode("utf-8", "surrogateescape").split("/")[strip:]
    if not parts or ".." in parts or not parts[-1]:
        raise ValueError("invalid path")

    return "/".join(part for part in parts if part and part != ".")


def span(field):
    line, sep, count = field[1:].partition(b",")
    length = int(count) if sep else 1
    start = int(line) - int(length > 0)
    if length < 0 or start < 0:
        raise ValueError("invalid hunk range")

    return start, length


def hunk(rows, i):
    fields = rows[i].split()
    if len(fields) < 4 or not fields[1].startswith(b"-") or not fields[2].startswith(b"+") or fields[3] != b"@@":
        raise ValueError("invalid hunk")

    start, removed = span(fields[1])
    dest, added = span(fields[2])
    i += 1
    before, after = [], []
    while len(before) < removed or len(after) < added:
        if i == len(rows) or rows[i] and not rows[i].startswith((b"+", b"-", b" ")):
            raise ValueError("short hunk")

        prefix, text = rows[i][:1], rows[i][1:]
        i += 1
        if i < len(rows) and rows[i].startswith(b"\\ "):
            i += 1
        else:
            text += b"\n"

        if prefix != b"+":
            before.append(text)

        if prefix != b"-":
            after.append(text)

    if len(before) != removed or len(after) != added:
        raise ValueError("incorrect hunk lengths")

    return (start, dest, before, after), i


def revise(body, hunks):
    try:
        return apply_hunks(body, hunks)
    except ValueError:
        if b"\r\n" in body or not any(line.endswith(b"\r\n") for _, _, before, _ in hunks for line in before):
            raise

        normalized = [(start, dest, [line.replace(b"\r\n", b"\n") for line in before],
                       [line.replace(b"\r\n", b"\n") for line in after]) for start, dest, before, after in hunks]
        return apply_hunks(body, normalized)


def apply_hunks(body, hunks):
    lines = body.split(b"\n")
    source = [line + b"\n" for line in lines[:-1]]
    if lines[-1]:
        source.append(lines[-1])

    cursor = offset = 0
    revised = []
    for start, dest, before, after in hunks:
        pos = start + offset
        size = len(before)
        if pos < cursor or pos > len(source) or source[pos:pos + size] != before:
            matches = (j for j in range(cursor, len(source) - size + 1)
                       if size and source[j] == before[0] and source[j:j + size] == before)
            pos = next(matches, None)
            if pos is None or next(matches, None) is not None:
                raise ValueError("unmatched or ambiguous context")

            offset = pos - start

        revised.extend(source[cursor:pos])
        if not size and dest + offset != len(revised):
            raise ValueError("inconsistent hunk positions")

        revised.extend(after)
        cursor = pos + size

    revised.extend(source[cursor:])
    return b"".join(revised)


class Series:
    def __init__(self):
        self.wanted = set()
        self.edits = []
        self.issues = []

    def parse(self, name, blob, strip):
        if blob is None:
            raise ValueError("missing patch")

        rows = blob.removesuffix(b"\n").split(b"\n")
        i = 0
        found = False
        while i + 1 < len(rows):
            if rows[i].startswith((b"rename from ", b"copy from ")):
                move = rows[i].startswith(b"rename")
                old = filename(rows[i].partition(b" from ")[2], 0)
                new = filename(rows[i + 1].partition(b" to ")[2], 0)
                if scope(old) or scope(new):
                    self.wanted.update((old, new))
                    self.edits.append((name, old, new, "rename" if move else "copy", []))

                found = True
                i += 2
                continue

            if not (rows[i].startswith(b"--- ") and rows[i + 1].startswith(b"+++ ")):
                i += 1
                continue

            old, new = (filename(header[4:], strip) for header in rows[i:i + 2])
            link = b"new file mode 120000" in rows[max(0, i - 4):i]
            i += 2
            if i >= len(rows) or not rows[i].startswith(b"@@ "):
                raise ValueError("missing hunks")

            hunks = []
            while i < len(rows) and rows[i].startswith(b"@@ "):
                change, i = hunk(rows, i)
                hunks.append(change)

            found = True
            paths = {path for path in (old, new) if path and scope(path)}
            if not paths:
                continue

            self.wanted.update(paths)
            self.edits.append((name, old, new, "link" if link else "edit", hunks))

        if not found or b"GIT binary patch" in rows:
            raise ValueError("unsupported patch format")

    def apply(self, base):
        images = dict(base)
        errors = {}
        for name, old, new, action, hunks in self.edits:
            path = new or old
            if action == "edit" and old and new and new not in images and old in images:
                path = old

            try:
                if action in ("rename", "copy"):
                    if old not in images or new in images or old in errors:
                        raise ValueError("unresolved copy or rename")

                    images[new] = images[old]
                    if action == "rename":
                        del images[old]

                    continue

                if action == "link":
                    raise ValueError("symbolic link")

                if old is None and path in images:
                    raise ValueError("creation over existing file")

                if path not in images and hunks[0][:3] != (0, 0, []):
                    raise ValueError("missing original")

                body = revise(images.get(path, b""), hunks)
                if new is None:
                    if body:
                        raise ValueError("partial deletion")

                    images.pop(path, None)
                else:
                    images[path] = body
            except ValueError as error:
                errors[path] = f"{name}: {error}"
                if action == "rename":
                    errors[old] = errors[path]

        return {path: text for path, text in images.items() if path not in errors}, errors


def prepare(changes):
    series = Series()
    for name, blob, *level in changes:
        try:
            strip = int(level[0]) if level else int(not name.endswith(" -p0"))
            series.parse(name, blob, strip)
        except ValueError as error:
            series.issues.append(f"{name}: {error}")

    return series
