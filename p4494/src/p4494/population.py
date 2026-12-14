import bisect
import collections
import concurrent.futures
import csv
import datetime
import email.utils
import gzip
import hashlib
import json
import lzma
import tarfile
import urllib.parse

from . import audit, census, fetch, report, study


BASE = study.ROOT / "population"


def lines(path):
    with path.open("rb") as stream:
        yield from map(json.loads, stream)


def write(name, rows):
    body = b"".join((json.dumps(row, sort_keys=True) + "\n").encode() for row in rows)
    return audit.save(BASE / name, body)


def verdicts():
    evidence = report.load()
    report.decisions(evidence["draw"])
    known = census.BASE / "known.jsonl"
    if study.digest(known) != evidence["known_sha256"]:
        raise ValueError("Mismatched known controls")

    decisions = {row[0]: "known" for row in lines(known)}
    with report.LABELS.open(encoding="utf-8") as stream:
        decisions.update({row["id"]: row["status"] for row in csv.DictReader(stream)})

    return decisions


def versions():
    decisions = verdicts()
    for package, version, files in census.schedule():
        scan = census.read((package, version, files))
        paths = set()
        contents = {}
        roles = collections.Counter()
        hits = collections.Counter()
        marked = set()
        loc = 0
        for entry in scan["entries"]:
            path, digest = entry[:2]
            if len(entry) == 2:
                continue

            scope = census.scope(path)
            status = decisions.pop(entry[4], None) if len(entry) > 3 else None
            if status:
                hits[scope + "_" + status] += 1

            if scope != "cpp" or path in paths:
                continue

            paths.add(path)
            contents[digest] = entry[2]
            loc += entry[2]
            role = audit.role(path)
            roles[role] += 1
            roles[role + "_loc"] += entry[2]
            if status in ("known", "observed"):
                roles[role + "_affected"] += 1
                marked.add(digest)

        if not paths:
            continue

        yield {
            "package": package, "version": version, "cpp_files": len(paths), "cpp_loc": loc,
            "unique_cpp_files": len(contents), "unique_cpp_loc": sum(contents.values()),
            "unique_affected": len(marked), "roles": dict(roles), "labels": dict(hits),
            "archive_bytes": sum({digest: size for _, digest, size in files}.values()),
            "patch_errors": len(scan["errors"]), "patch_issues": len(scan["issues"]),
        }

    if decisions:
        raise ValueError(f"{len(decisions)} audit decisions unmatched")


MARKERS = {"CMakeLists.txt": "cmake", "meson.build": "meson", "configure.ac": "autotools",
           "configure.in": "autotools", "Makefile.am": "autotools", "GNUmakefile": "make",
           "Makefile": "make", "makefile": "make"}
IMPLEMENTATIONS = tuple(name.encode() for name in census.CXX[:census.CXX.index(".H")])


def choose(rows):
    selected = {}
    for row in rows:
        package = row["package"]
        key = hashlib.sha256((package + "\0" + row["version"]).encode()).digest()
        if package not in selected or key < selected[package][0]:
            selected[package] = key, row

    return {package: selected[package][1] for package in sorted(selected)}


def normalize(url):
    if not url:
        return ""

    parsed = urllib.parse.urlsplit(url.split()[0])
    host = (parsed.hostname or "").lower().removeprefix("www.")
    path = parsed.path.rstrip("/").removesuffix(".git")
    if host in ("github.com", "gitlab.com", "salsa.debian.org", "codeberg.org", "bitbucket.org"):
        if path.count("/") < 2:
            return ""

        if host == "github.com":
            path = path.lower()

    if not host or not path and host in ("sourceforge.net", "gnu.org", "debian.org"):
        return ""

    return host + path + ("?" + parsed.query if parsed.query else "")


def metadata(selected):
    rows = {}
    for component, (sha, contents_sha) in census.INDEXES.items():
        with lzma.open(census.index(component, "Sources.xz", sha), "rt") as stream:
            for entry in stream.read().strip().split("\n\n"):
                fields = dict(line.split(": ", 1) for line in entry.splitlines()
                              if line.startswith(("Package: ", "Version: ", "Homepage: ", "Vcs-Git: ",
                                                  "Section: ", "Standards-Version: ")))
                package = component + "/" + fields["Package"]
                if package not in selected or fields["Version"] != selected[package]["version"]:
                    continue

                upstream = []
                for line in entry.split("\nChecksums-Sha256:\n")[1].splitlines():
                    if not line.startswith(" "):
                        break

                    digest, size, name = line.split()
                    if ".orig.tar." in name and not name.endswith(".asc") and int(size) >= 65536:
                        upstream.append(digest)

                sections = set()
                for line in entry.partition("\nPackage-List:")[2].splitlines()[1:]:
                    if not line.startswith(" "):
                        break

                    sections.add(line.split()[2].split("/")[-1])

                rows[package] = {
                    "homepage": normalize(fields.get("Homepage")), "vcs": normalize(fields.get("Vcs-Git")),
                    "section": fields.get("Section", "unknown").split("/")[-1],
                    "standards": fields.get("Standards-Version", "unknown"), "upstream": upstream,
                    "builds": set(), "top_builds": set(), "c_files": 0, "cpp_implementations": 0,
                    "binary_sections": sorted(sections),
                }

        with gzip.open(census.index(component, "Contents-source.gz", contents_sha)) as stream:
            for line in stream:
                path, _, owners = line.rpartition(b"\t")
                filename = path.rpartition(b"/")[2]
                marker = MARKERS.get(filename.decode("utf-8", "surrogateescape"))
                if path.startswith(b".pc/") or not marker and not filename.endswith(IMPLEMENTATIONS + (b".c",)):
                    continue

                for owner in owners.strip().decode().split(","):
                    row = rows.get(component + "/" + owner)
                    if row is None:
                        continue

                    if marker:
                        row["builds"].add(marker)
                        if b"/" not in path:
                            row["top_builds"].add(marker)
                    elif filename.endswith(b".c"):
                        row["c_files"] += 1
                    else:
                        row["cpp_implementations"] += 1

    for row in rows.values():
        row["builds"] = sorted(row["builds"])
        row["top_builds"] = sorted(row["top_builds"])

    return rows


def clusters(rows):
    parent = {name: name for name in rows}

    def root(name):
        while parent[name] != name:
            name = parent[name]

        return name

    owners = {}
    for package, row in rows.items():
        for token in (row["homepage"], row["vcs"], *row["upstream"]):
            if token:
                left, right = sorted((root(package), root(owners.setdefault(token, package))))
                parent[right] = left

    return {package: root(package) for package in rows}


def frame(selected, context):
    groups = clusters(context)
    for package, row in selected.items():
        yield {
            **{key: row[key] for key in ("package", "version", "cpp_files", "cpp_loc", "unique_cpp_files",
                                         "unique_cpp_loc", "archive_bytes")},
            **{key: value for key, value in context[package].items() if key not in ("binary_sections", "cpp_implementations")},
            "cluster": groups[package],
        }


def changelog(stream, archive):
    if archive.endswith(".diff.gz"):
        active = False
        with gzip.GzipFile(fileobj=stream, mode="rb") as changes:
            for line in changes:
                if line.startswith(b"+++ "):
                    active = line.split()[1].endswith(b"/debian/changelog")
                elif active and line.startswith(b"+"):
                    yield line[1:]

        return

    with tarfile.open(fileobj=stream, stream=True) as tree:
        for member in tree:
            path = member.name.removeprefix("./")
            if path == "debian/changelog" or path.count("/") == 2 and path.endswith("/debian/changelog"):
                if member.isfile():
                    yield from tree.extractfile(member)
                    return


def dates(package, version, history):
    dates = []
    active = False
    first = True
    invalid = 0
    for line in history:
        if line.startswith((package + " (").encode()):
            if first and not line.startswith((package + " (" + version + ")").encode()):
                return {"reason": "changelog version mismatch"}

            first = False
            active = True
        elif active and line.startswith(b" -- ") and b">" in line:
            active = False
            try:
                stamp = email.utils.parsedate_to_datetime(line.rpartition(b">")[2].strip().decode("ascii")).date()
            except (ValueError, TypeError, OverflowError):
                invalid += 1
                continue

            if 1993 <= stamp.year and stamp <= datetime.date(2026, 12, 13):
                dates.append(stamp)
            else:
                invalid += 1

    if not dates:
        return {"reason": "no matching dated changelog entry"}

    return {"oldest": min(dates).isoformat(), "newest": max(dates).isoformat(),
            "dated": len(dates), "invalid_dates": invalid}


def history(job):
    package, version, files = job
    archive = next((f for f in files if ".debian.tar." in f[0] or f[0].endswith(".diff.gz")), None)
    if archive is None and len(files) == 1:
        archive = files[0]

    if archive is None:
        return {"package": package, "version": version, "reason": "no packaging archive"}

    path, digest, size = archive
    record = {"package": package, "version": version, "archive": path, "sha256": digest, "bytes": size}
    if size > 5_000_000:
        return {**record, "reason": "archive exceeds 5 MB"}

    cache = BASE / "dates" / (digest + ".json")
    if cache.exists():
        saved = json.loads(cache.read_bytes())
        if record.items() <= saved.items():
            return saved

    with fetch.get_archive(*archive) as stream:
        record.update(dates(package.partition("/")[2], version, changelog(stream, path)))

    audit.save(cache, json.dumps(record, sort_keys=True).encode())
    return record


def histories(projects):
    selected = {(row["package"], row["version"]) for row in projects}
    jobs = [job for job in census.schedule() if job[:2] in selected]
    (BASE / "dates").mkdir(exist_ok=True)
    with concurrent.futures.ProcessPoolExecutor(4) as pool:
        return sorted(pool.map(history, jobs), key=lambda row: row["package"])


def purpose(row):
    sections = {row["section"]}
    if row["section"] in ("misc", "unknown"):
        sections = set(row["binary_sections"]) - {"misc", "doc", "oldlibs", "debug"}

    if not sections:
        return "unknown"

    categories = {"libs" if name == "libdevel" else name for name in sections}
    return next(iter(categories)) if len(categories) == 1 else "multiple"


def projects(frame_rows, selected, context, ages):
    dates_by_package = {row["package"]: row.get("oldest") for row in ages}
    for header in frame_rows:
        package = header["package"]
        row = selected[package]
        details = context[package]
        loc = row["unique_cpp_loc"]
        size = ("0-999", "1000-9999", "10000-99999", "100000+")[bisect.bisect((1000, 10000, 100000), loc)]
        role = next((r for r in audit.ROLES if 2 * row["roles"].get(r, 0) > row["cpp_files"]), "mixed")
        mix = "both" if details["cpp_implementations"] else "c_only"
        if not details["c_files"]:
            mix = "cpp_only" if details["cpp_implementations"] else "neither"

        oldest = dates_by_package[package]
        age = "unknown"
        if oldest:
            age = ("pre-2005", "2005-2014", "2015-2019", "2020+")[bisect.bisect((2005, 2015, 2020), int(oldest[:4]))]

        affected = sum(row["labels"].get("cpp_" + status, 0) for status in ("known", "observed"))
        yield {
            **header, **row, "size": size, "role": role, "mix": mix, "purpose": purpose(details),
            "cpp_implementations": details["cpp_implementations"], "binary_sections": details["binary_sections"],
            "oldest": oldest, "age": age, "organization": "unknown", "affected": affected,
        }


def summarize(rows, role=None):
    if role:
        values = [(r["cluster"], r["roles"][role], r["roles"][role + "_loc"],
                   r["roles"].get(role + "_affected", 0)) for r in rows if role in r["roles"]]
    else:
        values = [(r["cluster"], r["cpp_files"], r["cpp_loc"], r["affected"]) for r in rows]

    return {
        "packages": len(values), "observed_packages": sum(bool(v[3]) for v in values),
        "clusters": len({v[0] for v in values}), "observed_clusters": len({v[0] for v in values if v[3]}),
        "files": sum(v[1] for v in values), "lines": sum(v[2] for v in values),
        "observed_files": sum(v[3] for v in values),
    }


def distinct(selected):
    decisions = verdicts()
    seen = {}
    marked = set()
    for job in census.schedule():
        package, version, _ = job
        if package not in selected or version != selected[package]["version"]:
            continue

        for entry in census.read(job)["entries"]:
            if len(entry) < 3 or census.scope(entry[0]) != "cpp":
                continue

            digest = bytes.fromhex(entry[1])
            seen[digest] = entry[2]
            if len(entry) > 3 and decisions.get(entry[4]) in ("observed", "known"):
                marked.add(digest)

    return {"files": len(seen), "lines": sum(seen.values()), "observed_files": len(marked)}


def main():
    BASE.mkdir(exist_ok=True)
    rows = list(versions())
    artifacts = {"versions.jsonl": write("versions.jsonl", rows)}
    selected = choose(rows)
    context = metadata(selected)
    frame_rows = list(frame(selected, context))
    artifacts["frame.jsonl"] = write("frame.jsonl", frame_rows)
    ages = histories(frame_rows)
    artifacts["ages.jsonl"] = write("ages.jsonl", ages)
    population = list(projects(frame_rows, selected, context, ages))
    artifacts["projects.jsonl"] = write("projects.jsonl", population)

    groups = {}
    for key in ("size", "role", "mix", "purpose", "age", "organization"):
        buckets = collections.defaultdict(list)
        for row in population:
            buckets[row[key]].append(row)

        groups[key] = {title: summarize(group) for title, group in buckets.items()}

    summary = {
        "snapshot": study.SNAPSHOT, "revision": census.revision(), "artifacts": artifacts,
        "cpp_versions": len(rows), "selected": summarize(population), "distinct": distinct(selected),
        "groups": groups, "path_roles": {role: summarize(population, role) for role in audit.ROLES},
        "age_sources": collections.Counter(row.get("reason", "dated") for row in ages),
        "invalid_dates": sum(row.get("invalid_dates", 0) for row in ages),
        "definitions": {
            "selection": "Minimum SHA256 of component/name, NUL and version among versions with regular C++ files.",
            "cluster": "Connected by matching normalized Homepage, Vcs-Git or primary orig archive SHA256 at least 64 KiB. Packaging teams and shared sites can group separate projects.",
            "observed": "Lower count of C++ file paths in the known controls or labeled observed. Unlabeled files are not established negatives.",
            "distinct": "Identical whole-file SHA256 counted once across selected versions. Lines are physical lines.",
            "size": "Physical C++ lines after deduplicating file contents within the version.",
            "role": "Strict majority of C++ paths by the audit path heuristic, otherwise mixed. Path roles count each path in its own category.",
            "mix": "Package-wide Contents-source paths with .c and C++ implementation suffixes excluding quilt backups. Build markers use the same union across versions.",
            "purpose": "Debian source Section, falling back for misc or missing to binary sections excluding misc, doc, oldlibs and debug. Libraries include libdevel.",
            "age": "Earliest parseable same-name Debian changelog date from 1993 through 2026-12-13. Packaging history can be incomplete and does not date original code. Archive limit 5 MB.",
            "organization": "No verified upstream ownership classification in the indices.",
        },
    }

    audit.save(BASE / "strata.json", json.dumps(summary, indent=2, sort_keys=True).encode())
    return summary


if __name__ == "__main__":
    print(json.dumps(main(), indent=2))
