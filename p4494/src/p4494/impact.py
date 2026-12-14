import collections
import csv
import statistics

from . import audit, census, effects, expanded, families, population, report, study


LABELS = report.LABELS.with_name("extension.csv")


def inputs():
    pilot = report.load()
    pilot_ids = {r[0] for r in pilot["draw"]}
    inventory = {}
    for filename in (report.LABELS, LABELS):
        with filename.open(encoding="utf-8") as stream:
            for row in csv.DictReader(stream):
                if row["id"] in inventory or row["status"] not in ("excluded", "observed", "uncertain") or not row["basis"]:
                    raise ValueError(f"Invalid annotation {row['id']}")

                inventory[row["id"]] = row

    samples = {}
    eligible = set()
    for directory in (expanded.BASE, families.BASE):
        selected = {}
        for code, scope, tier, role, package, version, path, sha, snippets in population.lines(directory / "draw.jsonl"):
            label = inventory.get(code)
            if not label or (scope, tier) != (label["scope"], label["tier"]) or code in selected:
                raise ValueError(f"Mismatched file {code}")

            if not snippets and label["status"] != "uncertain":
                raise ValueError(f"Missing excerpts for {code}")

            selected[code] = (scope, tier, role, package, version, path, sha, label["status"])

        samples[directory] = selected
        eligible.update(selected)

    if inventory.keys() != eligible or not pilot_ids <= samples[expanded.BASE].keys():
        raise ValueError("Study membership mismatch")

    return pilot, pilot_ids, samples[expanded.BASE], samples[families.BASE]


def replication():
    with LABELS.open(encoding="utf-8") as stream:
        pairs = collections.Counter((row["status"], row["blind_status"])
                                    for row in csv.DictReader(stream) if row["blind_status"])

    return {
        "unit": "additional C++ excerpts grouped by file across both samples",
        "selection": "all newly observed C++ files, one pack ambiguity and a seeded sample of exclusions",
        "method": "separate agent without first-pass labels, shared tools, descriptive only",
        "files": pairs.total(), "agreements": sum(n for (a, b), n in pairs.items() if a == b),
        "pairs": [{"first": a, "second": b, "files": n} for (a, b), n in sorted(pairs.items())],
    }


def file_rates(pilot, pilot_ids, sample):
    counts = {group: collections.Counter(summary) for group, summary in pilot["counts"].items()}
    labels = collections.defaultdict(collections.Counter)
    for code, (scope, tier, role, *_, status) in sample.items():
        for group in (scope, role) if role else (scope,):
            if code in pilot_ids:
                counts[group][tier] -= 1
                counts[group]["known"] += status == "observed"
            else:
                labels[group, tier][status] += 1

    estimates = report.rates(counts, pilot["coverage"], labels)
    for group, estimate in estimates.items():
        estimate["controls"] = pilot["counts"][group].get("known", 0)
        estimate["pilot_observed"] = estimate["known_files"] - estimate["controls"]
        estimate["additional_observed"] = estimate["observed_files"] - estimate["known_files"]
        estimate["estimated_per_million_files"] = estimate["estimated_fraction"] * 1_000_000
        estimate["observed_per_million_lines"] = estimate["observed_files"] * 1_000_000 / counts[group]["lines"]

    return {
        "selected": len(sample), "pilot": len(pilot_ids), "additional": len(sample) - len(pilot_ids),
        "method": "condition on pilot and controls, sample remaining files without replacement within tier",
        "classification": "grouped, agent-assisted review of source excerpts",
        "seed": pilot["seed"], "tier_sizes": {k: dict(zip(audit.TIERS, v)) for k, v in expanded.LIMITS.items()},
        "blind_check": replication(),
        "draw_sha256": study.digest(expanded.BASE / "draw.jsonl"),
        "upper": "one-sided exact hypergeometric with Bonferroni correction",
        "comparisons": report.COMPARISONS, "simultaneous_confidence": 0.95,
        "uncertainty": "sampling only, unresolved labels counted in upper, roles assigned by path",
        "scopes": estimates,
    }


def observed(sample, project_sample):
    known = census.BASE / "known.jsonl"
    if study.digest(known) != report.load()["known_sha256"]:
        raise ValueError("Known declarations changed")

    files = {code: (scope, package, version, path, digest, "known")
             for code, scope, package, version, path, digest, _ in population.lines(known)}
    for code, (scope, _, _, package, version, path, digest, status) in (sample | project_sample).items():
        if status == "observed":
            files.setdefault(code, (scope, package, version, path, digest, "observed"))

    return files


def confirmed(sample, project_sample, metadata, sites):
    files = observed(sample, project_sample)
    cpp = {code: row for code, row in files.items() if row[0] == "cpp"}
    projects = {row[1] for row in cpp.values()}
    selected = [(code, v) for code, v in cpp.items() if metadata[v[1]]["version"] == v[2]]
    selected_packages = collections.Counter(row[1] for _, row in selected)
    cluster_counts = collections.Counter(metadata[p]["cluster"] for p in selected_packages)
    if files.keys() != sites.keys():
        raise ValueError("Migration and source screening disagree")

    edits = collections.Counter()
    for code, (_, package, version, *_) in cpp.items():
        edits[package, version] += sites[code]

    return {
        "interpretation": "minimum observed, screens overlap, no extrapolation", "files": len(cpp),
        "distinct_contents": len({v[4] for v in cpp.values()}), "packages": len(projects),
        "selected_files": len(selected), "selected_distinct_contents": len({v[4] for _, v in selected}),
        "selected_packages": len(selected_packages), "selected_clusters": len(cluster_counts),
        "package_versions": len(edits), "preserved_declaration_sites": sum(edits.values()),
        "preserved_per_million_physical_lines": 1_000_000 * sum(edits.values()) / report.load()["counts"]["cpp"]["lines"],
        "median_preserved_sites_per_observed_version": statistics.median(edits.values()),
        "max_preserved_sites_per_observed_version": max(edits.values()),
    }


def screening(manifest, sample, metadata):
    projects = {pkg: collections.Counter() for pkg, ver, arm in manifest["rows"] if arm == "random"}
    for scope, tier, role, pkg, version, _, _, verdict in sample.values():
        if metadata[pkg]["version"] != version:
            raise ValueError(f"Project version mismatch for {pkg}")

        projects[pkg][scope + "_" + verdict] += 1
        if scope == "cpp" and role == "remaining" and verdict == "observed":
            projects[pkg]["remaining_observed"] += 1

    n = len(projects)
    total = manifest["population"]
    endpoints = (*audit.SCOPES, "any")
    rates = {}
    for key in endpoints:
        scopes = audit.SCOPES if key == "any" else (key,)
        hits = {p for p, row in projects.items() if any(row[s + "_observed"] for s in scopes)}
        unknown = {p for p, row in projects.items() if any(row[s + "_uncertain"] for s in scopes)}
        gaps = {p for p in projects if metadata[p]["patch_errors"] or metadata[p]["patch_issues"]}
        rates[key] = {
            "projects": n, "observed": len(hits), "uncertain_only": len(unknown - hits),
            "fraction": len(hits) / n,
            "upper_fraction": study.upper(total, n, len(hits | unknown), len(endpoints)) / total,
            "all_patch_issues_affected_upper": study.upper(total, n, len(hits | unknown | gaps), len(endpoints)) / total,
            "observed_packages": sorted(hits),
        }

    return projects, {
        "population": total, "clusters_sampled": n, "candidate_files": len(sample),
        "covered": "one version per sampled representative, cpp lexer tokens, h and extensionless direct candidates",
        "excludes": "non-token text, unscreened macros, unbuilt generated files, unobserved members of clusters",
        "simultaneous_one_sided_confidence": 0.95, "comparisons": len(endpoints), "rates": rates,
    }


def stratify(outcomes, screening_rows, metadata, varargs):
    grouped = collections.defaultdict(lambda: collections.defaultdict(list))
    for entry in outcomes:
        if entry["arm"] != "random":
            continue

        package = entry["package"]
        meta = metadata[package]
        for key in ("age", "size", "mix", "purpose", "role", "organization"):
            grouped[key][meta[key]].append(entry)

        n = entry["varargs"]
        usage = "unverified" if not entry["baseline"] else "0" if not n else "1-9" if n < 10 else "10+"
        grouped["compiled_varargs"][usage].append(entry)
        n = varargs[package]
        grouped["source_varargs"]["0" if not n else "1-9" if n < 10 else "10+"].append(entry)

    groups = {}
    for key, buckets in grouped.items():
        groups[key] = {}
        for name, rows in sorted(buckets.items()):
            summary = effects.summarize(rows)
            summary["cpp_screen_positive"] = sum(bool(screening_rows[r["package"]]["cpp_observed"]) for r in rows)
            summary["cpp_files"] = sum(metadata[r["package"]]["cpp_files"] for r in rows)
            summary["source_fixed_varargs"] = sum(varargs[r["package"]] for r in rows)
            groups[key][name] = summary

    return groups
