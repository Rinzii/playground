import collections

from . import audit, census, impact, population, report


FRAME = population.BASE / "tiers.jsonl"
COPIES = population.BASE / "copies.jsonl"


def prepare():
    metadata = {(v["package"], v["version"]) for v in population.lines(population.BASE / "versions.jsonl")}
    pilot = population.verdicts()
    _, _, draw, projects = impact.inputs()
    marked = {row[4] for row in impact.observed(draw, projects).values() if row[0] == "cpp"}
    copies = []
    totals = collections.defaultdict(collections.Counter)
    for job in census.schedule():
        if job[:2] not in metadata:
            continue

        counts = totals[job[0]]
        for row in census.read(job)["entries"]:
            if len(row) < 3 or census.scope(row[0]) != "cpp":
                continue

            counts["files"] += 1
            counts["lines"] += row[2]
            if len(row) > 3:
                counts[pilot.get(row[4], row[3])] += 1
                if row[1] in marked:
                    copies.append([row[1], row[4], job[0], job[1]])

    actual = sum(totals.values(), collections.Counter())
    expected = report.load()["counts"]["cpp"]
    if any(actual[k] != expected[k] for k in ("files", "lines", "known")):
        raise ValueError("Incomplete file strata")

    population.write(COPIES.name, sorted(copies))
    return population.write(FRAME.name, [[pkg, totals[pkg]] for pkg in sorted(totals)])


def distinct(sample, projects, pilot_ids, estimate):
    files = impact.observed(sample, projects)
    matches = {code: row[4] for code, row in files.items() if row[0] == "cpp"}
    copies = {code: (digest, package, version) for digest, code, package, version in population.lines(COPIES)}
    if any(copies[code][0] != digest for code, digest in matches.items()):
        raise ValueError("Incomplete C++ duplicate lookup")

    frequency = collections.Counter(digest for digest, _, _ in copies.values())
    fixed = {digest for code, digest in matches.items() if code in pilot_ids or files[code][-1] == "known"}
    weighted = len(fixed)
    for code, (scope, tier, _, _, _, _, digest, status) in sample.items():
        if scope == "cpp" and status == "observed" and digest not in fixed:
            draw = estimate["sampled"][tier]
            weighted += draw["population"] / (draw["sample"] * frequency[digest])

    total = report.load()["counts"]["cpp"]["distinct_contents"]
    redundant = len(copies) - len(frequency)
    return {
        "method": "count fixed positives once, weight newly sampled positive paths by inverse sampling fraction and inverse SHA256 multiplicity",
        "population": total, "observed_contents": len(frequency), "matched_paths": len(copies),
        "packages": len({pkg for _, pkg, _ in copies.values()}),
        "versions": len({(pkg, ver) for _, pkg, ver in copies.values()}),
        "estimated_contents": weighted, "estimated_fraction": weighted / total,
        "upper_method": "simultaneous path upper count less observed redundant copies",
        "upper_fraction": min(1, (estimate["upper_files"] - redundant) / total),
    }


def estimate(counts):
    point = counts["known"] + counts["observed"]
    for tier in audit.TIERS:
        n = counts[tier + "_sample"]
        if n:
            point += counts[tier] * counts[tier + "_hits"] / n
        elif counts[tier]:
            return None

    return point / counts["files"]


def describe(packages, by_package, metadata):
    counts = sum((by_package[p] for p in packages), collections.Counter())

    return {
        "packages": len(packages), "clusters": len({metadata[p]["cluster"] for p in packages}),
        "files": counts["files"], "lines": counts["lines"],
        "held_out_files": sum(counts[t + "_sample"] for t in audit.TIERS),
        "observed_files": counts["known"] + counts["observed"] + sum(counts[t + "_hits"] for t in audit.TIERS),
        "estimated_fraction": estimate(counts),
    }


def summarize(sample, pilot_ids, metadata):
    counts = {package: collections.Counter(values) for package, values in population.lines(FRAME)}
    for code, (scope, tier, role, package, *_, status) in sample.items():
        if scope == "cpp" and code not in pilot_ids:
            counts[package][tier + "_sample"] += 1
            counts[package][tier + "_hits"] += status == "observed"

    groups = collections.defaultdict(lambda: collections.defaultdict(list))
    clusters = collections.defaultdict(collections.Counter)
    for package, meta in metadata.items():
        for key in ("age", "mix", "role", "size", "purpose", "organization"):
            groups[key][meta[key]].append(package)

        clusters[meta["cluster"]].update(counts[package])

    total = sum(clusters.values(), collections.Counter())
    largest = sorted(clusters, key=lambda k: (-clusters[k]["lines"], k))[:10]
    omitted = {key: {"removed_lines": clusters[key]["lines"], "estimated_fraction": estimate(total - clusters[key])}
               for key in largest}

    return {
        "unit": "all C++ file paths per package version grouped by selected package metadata",
        "purpose": "exploratory point estimates only, null for unsampled nonempty tiers",
        "by_group": {key: {name: describe(packages, counts, metadata) for name, packages in buckets.items()}
                     for key, buckets in groups.items()},
        "all_fraction": estimate(total), "excluding_largest_clusters_one_at_a_time": omitted,
    }
