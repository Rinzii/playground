import collections
import functools
import io
import itertools
import json
import os
import posixpath
import tempfile
from pathlib import Path, PurePosixPath


ROOT = "/__p4494__/"


def index(folder):
    if not folder.is_absolute() or folder.is_symlink():
        raise ValueError("Expected a private package directory")

    headers = collections.defaultdict(set)
    directories = collections.defaultdict(list)
    pending = [""]
    while pending:
        prefix = pending.pop()
        with os.scandir(folder / prefix) as entries:
            for entry in entries:
                name = prefix + entry.name
                if entry.is_dir(follow_symlinks=False):
                    directories[entry.name].append(name)
                    pending.append(name + "/")
                elif entry.is_file(follow_symlinks=False):
                    headers[entry.name].add(name)
                else:
                    raise ValueError("Unexpected package link or special file")

    @functools.lru_cache(maxsize=1024)
    def nested(path):
        with (folder / path).open("rb") as stream:
            return tuple(itertools.islice(names(stream.read(128 << 10)), 128))

    return headers, directories, {}, nested


def unique(paths, name):
    candidates = paths.get(name.rpartition("/")[2], ())
    matches = (path for path in candidates if path == name or path.endswith("/" + name))
    match = next(matches, None)

    return match if next(matches, None) is None else None


def names(body):
    for line in io.BytesIO(body):
        line = line.lstrip()
        if not line.startswith(b"#"):
            continue

        directive = line[1:].lstrip()
        if not directive.startswith(b"include"):
            continue

        spelling = directive[7:].lstrip()
        if spelling.startswith((b'<', b'"')):
            name, end, _ = spelling[1:].partition(b">" if spelling.startswith(b"<") else b'"')
            if end and name:
                yield os.fsdecode(name).removeprefix("./"), spelling.startswith(b'"')


def resolve(headers, parent, name, quoted, added):
    candidates = headers.get(name.rpartition("/")[2])
    if not candidates or name.startswith("/"):
        return None, None

    if quoted:
        relative = posixpath.normpath(posixpath.join(parent, name))
        if relative in candidates:
            prefix = relative[:-len(name)] if len(candidates) == 1 and relative.endswith(name) else None
            return relative, prefix

    if ".." in name.split("/"):
        return None, None

    found = unique(headers, name)
    if found:
        return found, found[:-len(name)]

    for prefix in added:
        if prefix + name in candidates:
            return prefix + name, None

    while parent:
        for prefix in (parent + "/", parent + "/include/"):
            if prefix + name in candidates:
                return prefix + name, prefix

        parent = parent.rpartition("/")[0]

    return None, None


def roots(headers, nested, parent, body):
    pending = collections.deque([(parent, names(body))])
    seen = set()
    added = {}
    remaining = 32768
    while pending:
        directory, directives = pending.popleft()
        for name, quoted in directives:
            found, prefix = resolve(headers, directory, name, quoted, added)
            if found is None:
                continue

            if prefix is not None and prefix not in added:
                remaining -= len(os.fsencode(ROOT + prefix)) + 12
                if remaining < 0:
                    return

                added[prefix] = None
                yield ROOT + prefix

            if len(seen) < 64 and found not in seen:
                seen.add(found)
                pending.append((found.rpartition("/")[0], nested(found)))


def command(original, folder, index, path, body):
    headers, directories, overlays, nested = index
    candidate = PurePosixPath(path)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ValueError("Invalid candidate path")

    command = original.copy()
    slot = command.index("-ivfsoverlay") + 1
    system = command[slot]
    if system not in overlays:
        spec = json.loads(Path(system).read_bytes())
        if spec.get("redirecting-with") != "redirect-only":
            raise ValueError("Expected a restricted system include overlay")

        spec["roots"].append({"type": "directory-remap", "name": ROOT, "use-external-name": False,
                              "external-contents": str(folder)})
        with tempfile.NamedTemporaryFile("w", dir=folder.parent, suffix=".json", delete=False) as stream:
            json.dump(spec, stream)
            overlays[system] = stream.name

    command[slot] = overlays[system]
    parent = candidate.as_posix().rpartition("/")[0]
    if parent and not (folder / parent).is_dir():
        parent = unique(directories, parent) or parent

    command.extend(["-iquote", ROOT + parent])
    for directory in roots(headers, nested, parent, body):
        command.extend(["-idirafter", directory])

    return command
