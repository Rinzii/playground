import collections
import csv
import hashlib
import json
from pathlib import Path

from . import audit, census, study


LABELS = Path(__file__).with_name("audit.csv")
LABELS_SHA = "3602d0d3ffa4ec10b6f769ff3f36a175e1f1b61b8e36e0ced2919a92d6fac0ca"
EVIDENCE_SHA = "eb888c512b7d2b1a96590a1c44fbd3dd332873402179eae52898c8d9295c0cff"
GROUPS = (*audit.SCOPES, *audit.ROLES)
COMPARISONS = len(GROUPS) * len(audit.TIERS)


def load():
    if not audit.EVIDENCE.exists():
        raise FileNotFoundError("No local evidence. Run p4494 all to scan Debian (~155 GB).")

    body = audit.EVIDENCE.read_bytes()
    if hashlib.sha256(body).hexdigest() != EVIDENCE_SHA or study.digest(LABELS) != LABELS_SHA:
        raise ValueError("Census evidence or labels differ from the pinned study")

    evidence = json.loads(body)
    if evidence["revision"] != census.revision() or evidence["seed"] != audit.SEED:
        raise ValueError("Census revision mismatch")

    return evidence


def decisions(draw):
    selected = {code: (scope, tier, role) for code, scope, tier, role in draw}
    counts = collections.defaultdict(collections.Counter)
    with LABELS.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            match = selected.pop(row["id"], None)
            if not match or match[:2] != (row["scope"], row["tier"]):
                raise ValueError(f"Unexpected audit row {row['id']}")

            verdict = row["status"]
            if verdict not in ("observed", "uncertain", "excluded") or not row["basis"].strip():
                raise ValueError(f"Invalid audit row {row['id']}")

            scope, tier, role = match
            counts[scope, tier][verdict] += 1
            if role:
                counts[role, tier][verdict] += 1

    if selected:
        raise ValueError(f"Missing {len(selected)} audit decisions")

    return counts


def estimate(group, counts, labels):
    known = counts.get("known", 0)
    point = upper = known
    sampled = {}
    for tier in audit.TIERS:
        population = counts.get(tier, 0)
        verdicts = labels[group, tier]
        n = verdicts.total()
        observed = verdicts["observed"]
        ambiguous = verdicts["uncertain"]
        bound = study.upper(population, n, observed + ambiguous, COMPARISONS)
        sampled[tier] = {
            "population": population, "sample": n, "observed": observed, "uncertain": ambiguous,
            "excluded": verdicts["excluded"], "upper_files": bound,
        }
        upper += bound
        if n and point is not None:
            point += population * observed / n
        elif population:
            point = None

    files = counts["files"]
    return {
        "known_files": known, "observed_files": known + sum(s["observed"] for s in sampled.values()),
        "sampled": sampled, "estimated_files": point,
        "estimated_fraction": point / files if point is not None else None,
        "upper_files": upper, "upper_fraction": upper / files,
        "upper_distinct_fraction": min(1, upper / counts["distinct_contents"]),
    }


def rates(counts, coverage, labels):
    estimates = {group: estimate(group, counts[group], labels) for group in GROUPS}
    for group in audit.SCOPES:
        measured = counts[group]
        indexed = coverage["scopes"][group]
        if measured["files"] + measured.get("binary", 0) + measured.get("link", 0) != indexed["version_entries"]:
            raise ValueError(f"Inconsistent coverage for {group}")

        missing = indexed["version_errors"] + indexed["missing_version_slots"]
        affected = estimates[group]["upper_files"] + missing
        population = measured["files"] + missing
        estimates[group]["patch_gap_sensitivity_fraction"] = min(1, (affected + measured["patch_issue_files"]) / population)
        estimates[group]["whole_version_sensitivity_fraction"] = min(1, (affected + measured["any_issue_files"]) / population)

    return estimates


def report():
    evidence = load()
    estimates = rates(evidence["counts"], evidence["coverage"], decisions(evidence["draw"]))
    controls = evidence["controls"]
    return {
        "paper": "P4494R0", "suite": "sid", "snapshot": study.SNAPSHOT,
        "components": list(census.INDEXES), "cpp_suffixes": census.CXX,
        "unit": "source_package_version_file", "endpoint": "source_spelling_of_comma_less_varargs",
        "excluded_endpoints": ["build_failures", "macro_expansion_sites", "generated_translation_units"],
        "evidence_sha256": EVIDENCE_SHA, "labels_sha256": LABELS_SHA,
        "scanner_sha256": evidence["revision"],
        "artifacts": {name + ".jsonl": evidence[name + "_sha256"] for name in ("draw", "known", "gaps")},
        **{k: evidence[k] for k in ("packages", "versions", "tar_references", "tar_paths", "package_tar_hashes",
                                   "distinct_tar_hashes", "changes", "coverage", "counts")},
        "controls": {
            **controls["counts"], "missed": controls["counts"].get("missed", 0),
            "unexpected": controls["counts"].get("unexpected", 0),
            "probe_examples": sum(map(len, controls["probes"].values())),
            "distinct_parameter_lists": len(controls["probes"]),
        },
        "audit": {
            "seed": evidence["seed"], "sampling": "stratified_without_replacement",
            "sampled_files": len(evidence["draw"]), "known_excluded_from_sampling": True,
            "uncertainty": "sampling_only_conditional_on_file_classification_and_coverage",
            "upper_bound": "exact_hypergeometric", "adjustment": "bonferroni",
            "simultaneous_confidence": 0.95, "comparisons": COMPARISONS,
            "uncertain_counted_in_upper": True, "path_groups": audit.ROLES,
            "scopes": estimates,
        },
    }
