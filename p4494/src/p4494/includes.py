import collections
import io
import json
import os
import tempfile
from pathlib import Path, PurePosixPath


ROOT = "/__p4494__/"


def index(folder):
    if not folder.is_absolute() or folder.is_symlink():
        raise ValueError("Expected a private package directory")

    headers = collections.defaultdict(list)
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
                    headers[entry.name].append(name)
                else:
                    raise ValueError("Unexpected package link or special file")

    return headers, directories, {}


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
                yield os.fsdecode(name).removeprefix("./")


def command(original, folder, index, path, body):
    headers, directories, overlays = index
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
    added = set()
    remaining = 32768
    for name in names(body):
        found = unique(headers, name)
        if not found:
            continue

        directory = ROOT + found[:-len(name)]
        if directory in added:
            continue

        remaining -= len(os.fsencode(directory)) + 12
        if remaining < 0:
            break

        command.extend(["-idirafter", directory])
        added.add(directory)

    return command
