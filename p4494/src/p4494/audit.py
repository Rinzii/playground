import collections
import csv
import functools
import gzip
import hashlib
import json

from . import census, coverage, postimage
from .fetch import get_archive
from .measure import CONTROLS, SEED, line_key


SCOPES = ("cpp", "h", "bare")
TIERS = ("direct", "other_token", "text")
ROLES = ("test_example", "vendored", "remaining")
LIMITS = {"cpp": (384, 512, 512), "h": (192, 192, 192), "bare": (96, 96, 96)}
EXAMPLES = {
    "5b09338122a74c3cc02ecf875e9818995bad9ebe3765fd4ec49ccce67fa85c7f": "polybar xpp sizeof.cpp",
    "e5de27879a1a8d78f5564d26843c660892bf1e202ec7facc0f402c679b45aa0b": "gcc vt-65790.C",
    "566f189e3fd2a6e7b36c071857a7f097510bca9490f80ecf2b9fdcbdbe43505b": "gcc fd-bind-pr107783.C",
    "c7138f75f145d30ceced26c9fe7622ed3cb93e8d6756a825306308476ecdbcfe": "boost proto make.hpp",
}
TEST = set("test tests testsuite testing unittest unittests regress regression regressions benchmark benchmarks example examples sample samples demo demos g++.dg".split())
VENDOR = set("thirdparty third-party third_party 3rdparty external vendor vendored bundled deps contrib submodules extern".split())
BASE = census.BASE
EVIDENCE = BASE / "evidence.json"
EXPOSED = BASE / "exposed"


def role(path):
    parts = path.lower().split("/")
    name = parts[-1].replace("-", ".").replace("_", ".").split(".")
    if TEST.intersection(parts) or TEST.intersection(name):
        return "test_example"

    if VENDOR.intersection(parts) or "boost/boost/" in path.lower() or "extra/boost/" in path.lower():
        return "vendored"

    return "remaining"


def controls(rows, stream):
    writer = csv.writer(stream, lineterminator="\n")
    writer.writerow(["package", "path", "line", "digest", "expected"])
    for row in sorted(rows, key=lambda r: (r["path"], r["line"])):
        line = row["context"].strip()
        if any("constchar*" + name + "...)" in "".join(line.split())
               for name in ("", "fmt", "format", "message", "str", "msg")):
            live = not line.startswith(('gl("', "} // TSyncSession", "Details on commit timestamps"))
            writer.writerow([row["package"], row["path"].partition("/")[2], row["line"], line_key(line), int(live)])


def standalone(clause):
    if not clause.startswith("(") or not clause.endswith(")") or clause.count("...") != 1:
        return False

    if not all(c in " \t*,._()" or c.isascii() and c.isalpha() for c in clause):
        return False

    return all(part.strip().startswith(("const char", "char", "int", "float", "struct _iobuf"))
               for part in clause[1:-1].split(","))


def crosscheck(found):
    probes = collections.defaultdict(list)
    counts = collections.Counter()
    with CONTROLS.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            package, path, key = row["package"], row["path"], row["digest"]
            lines = found[package, path, key]
            expected = row["expected"] == "1"
            counts["positive" if expected else "negative"] += 1
            if bool(lines) != expected:
                counts["missed" if expected else "unexpected"] += 1

            if lines:
                clause = lines.pop(min(lines))
                if expected and standalone(clause):
                    probes[clause].append(f"{package}/{path}:{row['line']}")

    return {"counts": counts, "probes": probes}


def exposure_path(path):
    return isinstance(path, str) and census.scope(path) and not {"", ".", ".."}.intersection(path.split("/"))


def exposed(job, issues):
    if not issues:
        return set()

    from . import units

    key = units.key([census.revision(), job, issues])
    path = EXPOSED / (key + ".json")
    if path.exists():
        identity, paths = units.load(path)
        if identity != key or paths is not None and (
            not isinstance(paths, list) or not all(map(exposure_path, paths)) or paths != sorted(set(paths))
        ):
            raise ValueError(f"Invalid patch exposure for {job[:2]}")

        return None if paths is None else set(paths)

    paths = patch_paths(job, issues)
    EXPOSED.mkdir(parents=True, exist_ok=True)
    units.save(path, [key, None if paths is None else sorted(paths)])
    return paths


def patch_paths(job, issues):
    files = job[2]
    packaging = next(f for f in files if f[0].endswith(".diff.gz") or ".debian.tar." in f[0])
    with get_archive(*packaging) as stream:
        if packaging[0].endswith(".diff.gz"):
            with gzip.GzipFile(fileobj=stream, mode="rb") as diff:
                changes = [(packaging[0], diff.read(), 1)]
        else:
            upstream = next((f for f in files if ".orig.tar." in f[0]), None)
            changes = list(postimage.series(stream, upstream))

    names = {issue.rpartition(": ")[0] for issue in issues}
    paths = set()
    for name, body, strip in changes:
        if name not in names:
            continue

        names.remove(name)
        if not body or any(marker in body for marker in (b"GIT binary patch", b"rename from ", b"copy from ")):
            return None

        rows = body.splitlines()
        pairs = [(a, b) for a, b in zip(rows, rows[1:]) if a.startswith(b"--- ") and b.startswith(b"+++ ")]
        headers = sum(row.startswith((b"--- ", b"+++ ", b"*** ")) for row in rows)
        if not pairs or headers != 2 * len(pairs):
            return None

        for pair in pairs:
            for header in pair:
                try:
                    path = postimage.filename(header[4:], strip)
                except ValueError:
                    return None

                if path and census.scope(path):
                    paths.add(path)

    return None if names else paths


@functools.cache
def positives():
    with CONTROLS.open(encoding="utf-8") as stream:
        return {(row["package"], row["path"], row["digest"]) for row in csv.DictReader(stream)
                if row["expected"] == "1"}


def verified(digest, matches):
    return digest in EXAMPLES or any(tuple(match[:3]) in positives() for match in matches)


def collect(work):
    groups = (*SCOPES, *ROLES)
    counts = {group: collections.Counter() for group in groups}
    unique = {group: set() for group in groups}
    packages = {group: set() for group in groups}
    positive_packages = {group: set() for group in groups}
    found = collections.defaultdict(dict)
    sampled = collections.defaultdict(list)
    changes = collections.Counter()
    known = []
    gaps = []

    for job in work:
        package, version, _ = job
        scan = census.read(job)
        changes.update({key: scan[key] for key in ("patches", "modified", "created", "deleted")})
        affected = exposed(job, scan["issues"])
        if scan["errors"] or scan["issues"]:
            gaps.append([package, version, scan["issues"], scan["errors"], None if affected is None else sorted(affected)])

        changes["unknown_scope_versions"] += affected is None

        for row in scan["entries"]:
            path, digest = row[:2]
            scope = census.scope(path)
            if not scope:
                continue

            origin = role(path) if scope == "cpp" else None
            categories = (scope, origin) if origin else (scope,)
            if digest in ("link", "binary"):
                for group in categories:
                    counts[group][digest] += 1

                continue

            suspect = affected is None or bool(affected) and (path in affected or path.partition("/")[2] in affected)
            content = bytes.fromhex(digest)
            for group in categories:
                counts[group]["files"] += 1
                counts[group]["lines"] += row[2]
                counts[group]["patch_issue_files"] += suspect
                counts[group]["any_issue_files"] += bool(scan["issues"])
                unique[group].add(content)
                packages[group].add(package)

            if len(row) == 3:
                continue

            tier, code, tokens, direct, matches, excerpts = row[3:]
            confirmed = verified(digest, matches)
            for source, filename, key, start, clause in matches:
                identity = source, filename, key
                if source == package.partition("/")[2] + "_" + version:
                    found[identity][code, start] = clause

            for group in categories:
                counts[group]["tokens"] += tokens
                counts[group]["direct_sites"] += direct
                counts[group]["known" if confirmed else tier] += 1
                if confirmed:
                    positive_packages[group].add(package)

            if confirmed:
                known.append([code, scope, package, version, path, digest, EXAMPLES.get(digest, "control")])
            elif excerpts:
                sampled[scope, tier].append([code, scope, tier, origin, package, version, path, digest, excerpts])

    for group in groups:
        counts[group]["distinct_contents"] = len(unique[group])
        counts[group]["packages"] = len(packages[group])
        counts[group]["known_packages"] = len(positive_packages[group])

    draw = []
    for scope in SCOPES:
        for tier, limit in zip(TIERS, LIMITS[scope]):
            draw.extend(sorted(sampled[scope, tier])[:limit])

    archives = [(package, path, sha) for package, _, files in work for path, sha, _ in files if ".tar." in path]
    study = {
        "revision": census.revision(), "seed": SEED, "packages": len({job[0] for job in work}), "versions": len(work),
        "tar_references": len(archives), "tar_paths": len({path for _, path, _ in archives}),
        "package_tar_hashes": len({(package, sha) for package, _, sha in archives}),
        "distinct_tar_hashes": len({sha for _, _, sha in archives}),
        "counts": counts, "changes": changes, "controls": crosscheck(found),
        "draw": [entry[:4] for entry in draw],
    }

    return study, draw, known, gaps


def save(path, body):
    if path.exists():
        if path.read_bytes() != body:
            raise ValueError(f"Existing evidence differs at {path}")
    else:
        with path.open("xb") as stream:
            stream.write(body)

    return hashlib.sha256(body).hexdigest()


def checkpoints():
    work = census.schedule()
    missing = sum(not census.checkpoint(job).exists() for job in work)
    if missing:
        raise ValueError(f"{missing} source versions missing. Run p4494 scan.")

    return work


def build():
    work = checkpoints()
    study, draw, known, gaps = collect(work)
    for name, rows in (("draw", draw), ("known", known), ("gaps", gaps)):
        body = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)
        study[name + "_sha256"] = save(BASE / (name + ".jsonl"), body.encode())

    study["coverage"] = coverage.report(work)
    return save(EVIDENCE, json.dumps(study, sort_keys=True).encode())
