import collections
import gzip

from . import census


KINDS = ("link", "binary", "regular")
FIELDS = ("indexed", *KINDS, "quilt_metadata", "patch_unresolved", "unmatched", "missing_version_slots",
          "archive_only", "archive_only_nested", "version_entries", "version_errors")


def contents(component, sha, packages):
    expected = {package: [] for package in packages}
    with gzip.open(census.index(component, "Contents-source.gz", sha)) as stream:
        for row in stream:
            filename, names = row.rstrip(b"\n").rsplit(b"\t", 1)
            path = filename.decode("utf-8", "surrogateescape")
            if census.scope(path):
                for name in names.decode().split(","):
                    expected[name].append(path)

    return expected


def layout(paths, archives, expected):
    components = {archive.rpartition(".orig-")[2].split(".tar.")[0] for archive, _, _ in archives
                  if ".orig-" in archive}
    scores = collections.defaultdict(collections.Counter)
    for path in paths:
        root, _, suffix = path.partition("/")
        component = ""
        if root in components:
            component = root + "/"
            root, _, suffix = suffix.partition("/")

        if suffix:
            scores[component][root] += int(component + suffix in expected) - int(path in expected)

    prefixes = {}
    for component, counts in scores.items():
        best = counts.most_common(2)
        if best[0][1] > 0 and (len(best) == 1 or best[0][1] > best[1][1]):
            prefixes[component + best[0][0] + "/"] = component

    return prefixes


def reconcile(jobs, expected, summary):
    package = jobs[0][0]
    gcc = package.partition("/")[2].startswith("gcc-")
    scopes = summary["scopes"]
    found = {}
    nested = set()
    failures = collections.Counter()
    for job in jobs:
        scan = census.read(job)
        summary["versions_with_issues"] += bool(scan["issues"])
        summary["versions_with_errors"] += bool(scan["errors"])

        for path in scan["errors"]:
            kind = census.scope(path)
            if kind:
                scopes[kind]["version_errors"] += 1
                failures[path] += 1

        paths = {}
        for entry in scan["entries"]:
            path, key = entry[:2]
            kind = census.scope(path)
            if not kind:
                continue

            scopes[kind]["version_entries"] += 1
            if ((gcc and ".tar.xz/" in path) or
                    (package in census.BUNDLES and any(ext + "/" in path for ext in census.TARBALLS))):
                nested.add(path)
                continue

            name = "/".join(part for part in path.split("/") if part not in ("", "."))
            rank = KINDS.index(key) if key in KINDS else KINDS.index("regular")
            paths[name] = max(rank, paths.get(name, 0))

        prefixes = layout(paths, job[2], expected)
        for path, rank in paths.items():
            if path not in expected:
                for prefix, component in prefixes.items():
                    if path.startswith(prefix):
                        path = component + path[len(prefix):]
                        break

            found[path] = max(rank, found.get(path, 0))

    for path in sorted(expected):
        group = scopes[census.scope(path)]
        group["indexed"] += 1
        if path.startswith(".pc/"):
            group["quilt_metadata"] += 1
            found.pop(path, None)
        elif path in found:
            group[KINDS[found.pop(path)]] += 1
        else:
            reason = "patch_unresolved" if path in failures else "unmatched"
            group[reason] += 1
            group["missing_version_slots"] += len(jobs) - failures[path]
            if len(summary["gap_examples"]) < 10:
                summary["gap_examples"].append([package, path, reason])

    for path in found:
        scopes[census.scope(path)]["archive_only"] += 1

    for path in nested:
        group = scopes[census.scope(path)]
        group["archive_only"] += 1
        group["archive_only_nested"] += 1


def report(work):
    summary = {
        "packages": 0, "versions": len(work), "multiversion_packages": 0,
        "versions_with_issues": 0, "versions_with_errors": 0, "gap_examples": [],
        "scopes": {scope: dict.fromkeys(FIELDS, 0) for scope in ("cpp", "h", "bare")},
    }

    for component, (_, sha) in census.INDEXES.items():
        packages = collections.defaultdict(list)
        for job in work:
            source, _, name = job[0].partition("/")
            if source == component:
                packages[name].append(job)

        expected = contents(component, sha, packages)
        for package, jobs in sorted(packages.items()):
            summary["packages"] += 1
            summary["multiversion_packages"] += len(jobs) > 1
            reconcile(jobs, set(expected.pop(package)), summary)

    return summary
