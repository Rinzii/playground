import collections
import hashlib
import heapq
import json

from . import audit, census, direct, study


BASE = study.ROOT / "confirm"
PATH = BASE / "paths.json"
FILES_SHA256 = "d0957d22717e18351189050888484cfa84a9051c5a2eae83a4e294051847a6b7"
COVERAGE = {
    "versions": 44231, "hit_versions": 6599, "gap_versions": 105, "issues": 86, "errors": 27,
    "scopes": {"cpp": {"files": 32212, "sites": 120278}, "h": {"files": 28634, "sites": 134566},
               "bare": {"files": 14188, "sites": 46328}},
    "distinct_files": 36940, "distinct_sites": 146537, "selected_versions": 6599, "archive_bytes": 77852570532,
}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def validate(manifest):
    header = {key: value for key, value in manifest.items() if key != "files"}
    expected = {"coverage": COVERAGE, "files_sha256": FILES_SHA256,
                "snapshot": study.SNAPSHOT, "revision": census.revision()}
    if encode(header) != encode(expected) or hashlib.sha256(encode(manifest["files"])).hexdigest() != FILES_SHA256:
        raise ValueError("Changed direct-site census")


def representatives(files):
    unique = {}
    for row in files:
        digest, count = row[3:]
        if unique.setdefault(digest, row)[4] != count:
            raise ValueError(f"Inconsistent direct counts for {digest}")

    return unique.values()


def create():
    work = census.schedule()
    sizes = {job[:2]: sum(f[2] for f in job[2]) for job in work}
    scopes = {scope: {"files": 0, "sites": 0} for scope in audit.SCOPES}
    files = []
    hits = gaps = issues = errors = 0
    for job in sorted(work, key=lambda job: (sizes[job[:2]], job[:2])):
        scan = census.read(job)
        gaps += bool(scan["issues"] or scan["errors"])
        issues += len(scan["issues"])
        errors += len(scan["errors"])
        targets = direct.expected(scan)
        hits += bool(targets)
        for path, (digest, count) in sorted(targets.items()):
            scope = scopes[census.scope(path)]
            scope["files"] += 1
            scope["sites"] += count
            files.append([job[0], job[1], path, digest, count])

    unique = representatives(files)
    selected = {(row[0], row[1]) for row in files}
    coverage = {
        "versions": len(work), "hit_versions": hits, "gap_versions": gaps, "issues": issues, "errors": errors,
        "scopes": scopes, "distinct_files": len(unique), "distinct_sites": sum(row[-1] for row in unique),
        "selected_versions": len(selected), "archive_bytes": sum(sizes[key] for key in selected),
    }
    manifest = {"snapshot": study.SNAPSHOT, "revision": census.revision(), "coverage": coverage,
                "files": files, "files_sha256": hashlib.sha256(encode(files)).hexdigest()}
    validate(manifest)
    BASE.mkdir(parents=True, exist_ok=True)
    audit.save(PATH, encode(manifest))

    return manifest


def load():
    manifest = json.loads(PATH.read_bytes())
    validate(manifest)

    return manifest


def jobs(manifest, shard=None):
    index, count = (0, 1) if shard is None else shard
    if type(index) is not int or type(count) is not int or not 0 <= index < count:
        raise ValueError("Expected a zero-based shard index and positive shard count")

    wanted = collections.defaultdict(dict)
    for package, version, path, digest, sites in manifest["files"]:
        wanted[package, version][path] = digest, sites

    by_version = {job[:2]: job for job in census.schedule()}
    total_files = len(manifest["files"])
    total_sites = sum(scope["sites"] for scope in COVERAGE["scopes"].values())
    weights = {}

    for key, files in wanted.items():
        size = sum(f[2] for f in by_version[key][2])
        sites = sum(n for _, n in files.values())
        weights[key] = (size + COVERAGE["archive_bytes"] * len(files) // total_files
                        + COVERAGE["archive_bytes"] * sites // total_sites)

    loads = [(0, worker) for worker in range(count)]
    selected = []
    for key in sorted(weights, key=lambda key: (-weights[key], key)):
        load, worker = loads[0]
        heapq.heapreplace(loads, (load + weights[key], worker))
        if worker == index:
            selected.append((by_version[key], wanted[key]))

    return selected
