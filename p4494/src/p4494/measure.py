import collections
import csv
import functools
import hashlib
from pathlib import Path

from . import study
from .census import scope


SEED = "a8543f28521d07fb0df9f7092fc8ab4ea555edf1bd53b7a1"
CONTROLS = Path(__file__).with_name("controls.csv")


def spellings(content):
    start = 0
    if b".\\" not in content:
        while (start := content.find(b"...", start)) >= 0:
            yield start, start + 3
            start += 3

        return

    while (start := content.find(b".", start)) >= 0:
        end = start + 1
        for _ in range(2):
            while content.startswith(b"\\", end):
                end += 1
                while content[end:end + 1] in (b" ", b"\t", b"\f", b"\v"):
                    end += 1

                if content.startswith((b"\r\n", b"\n\r"), end):
                    end += 2
                elif content.startswith((b"\n", b"\r"), end):
                    end += 1
                else:
                    end -= 1
                    break

            if not content.startswith(b".", end):
                start += 1
                break

            end += 1
        else:
            yield start, end
            start = end


def line_key(line):
    return hashlib.sha256("".join(line.split()).encode()).hexdigest()[:24]


@functools.cache
def controls():
    rows = collections.defaultdict(list)
    with CONTROLS.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            rows[row["package"].partition("_")[0], row["path"].split("/")[-1]].append(row)

    return rows


def check(package, path, content, sites):
    rows = controls().get((package, path.split("/")[-1]))
    if not rows:
        return []

    matched = []
    for opening, offset, close in sites:
        if close == offset:
            continue

        start = content.rfind(b"\n", 0, offset) + 1
        end = content.find(b"\n", offset)
        key = line_key(content[start:end if end >= 0 else None].decode("latin1"))
        for row in rows:
            if key == row["digest"] and ("/" + path).endswith("/" + row["path"]):
                clause = content[opening:close + 1].decode("latin1") if close - opening < 256 else ""
                matched.append([row["package"], row["path"], key, start, clause])
                break

    return matched


def measure(package, version, path, content):
    if b"\0" in content[:8192]:
        return [path, "binary"]

    digest = hashlib.sha256(content).hexdigest()
    lines = content.count(b"\n") + int(bool(content) and not content.endswith(b"\n"))
    if b"..." not in content and (b".\\" not in content or not next(spellings(content), None)):
        return [path, digest, lines]

    sites = []
    study.lexer()(content, len(content), study.SITE(lambda *site: sites.append(site)))
    direct = sum(dots != end for _, dots, end in sites)
    tier = "direct" if direct else "other_token" if sites else "text"
    identity = "\0".join((SEED, package, version, path, digest)).encode("utf-8", "surrogateescape")
    code = hashlib.sha256(identity).hexdigest()[:24]
    matches = check(package.partition("/")[2], path, content, sites)
    snippets = []
    divisor = {"direct": 32, "other_token": 64, "text": 128}[tier]
    if scope(path) != "cpp":
        divisor *= 2

    if int(code[:8], 16) < 2**32 // divisor:
        tokens = {offset: close != offset for _, offset, close in sites}
        for offset, end in spellings(content):
            if len(snippets) == 128:
                snippets.append(None)
                break

            start = max(0, offset - 130)
            stop = min(len(content), end + 58, offset + 100)
            snippets.append([offset, tokens.get(offset), content[start:stop].decode("utf-8", "replace")])

    return [path, digest, lines, tier, code, len(sites), direct, matches, snippets]
