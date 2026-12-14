import collections
import concurrent.futures
import json
import shutil
import statistics
from pathlib import Path

from . import builds, census, design, study, units


def signatures(run):
    return {(d["file"], d["line"], d["name"], d["type"]) for d in run.get("declarations", [])}


def tested(run):
    if run.get("test") != 0:
        return False

    for line in run["test_evidence"]:
        if line.startswith("100% tests passed"):
            count = line.partition("out of ")[2].strip()
        elif line.startswith(("Ok:", "# PASS:", "PASS:")):
            count = line.partition(":")[2].strip()
            if line.startswith("PASS:") and count and not count.isdecimal():
                return True
        else:
            continue

        if count.isdecimal() and int(count):
            return True

    return False


def outcome(entry):
    old = entry.get("baseline", {})
    new = entry.get("proposed", {})
    baseline = builds.passes(old)
    proposed = builds.passes(new)
    paired = baseline and proposed and old["units"] == new["units"]
    reported = old.get("declarations", [])
    sites = {(d["file"], d["line"], d["column"], d["name"]): d for d in reported}
    missing = [d for d in sites.values() if d["form"] == "omitted"]
    forms = collections.Counter(d["form"] for d in sites.values())
    repair = entry.get("repaired", [])
    restored = len(repair) == 2 and all(builds.passes(r) and old["units"] == r["units"] for r in repair)
    preserved = restored and all(signatures(old) == signatures(r) for r in repair)
    tests = tested(old)
    loss = baseline and not proposed
    lost_build = loss and new.get("build") not in (None, "timeout", 0)
    diagnostic = lost_build and new.get("diagnostic", False)
    failure = new.get("failure") if loss else None
    header = diagnostic and bool(failure and failure.startswith("/usr/include/") and ": error: " in failure)
    dependencies = entry.get("dependencies")
    skipped = entry.get("skip")
    if skipped and skipped != "dependencies_unresolved":
        skipped = skipped.split()[0] if skipped.startswith(("source_", "no_supported_", "case_", "patch_", "unpacked_")) else "source_preparation"

    return {
        "package": entry["package"], "version": entry["version"], "arm": entry["arm"],
        "dependencies": dependencies, "dependencies_checked": dependencies is not None,
        "dependencies_unresolved": skipped == "dependencies_unresolved",
        "skipped": skipped, "system": old.get("system"), "baseline": baseline, "proposed": proposed,
        "baseline_failure": entry.get("skip") or old.get("failure"),
        "baseline_configure": old.get("configure"), "baseline_build": old.get("build"),
        "baseline_mismatched_modes": old.get("mismatched_modes"), "earlier_baselines": entry.get("earlier_baselines", []),
        "baseline_test": old.get("test"), "proposed_test": new.get("test"),
        "baseline_units": len(old.get("units", [])), "proposed_units": len(new.get("units", [])),
        "baseline_source_units": old.get("source_units"), "proposed_source_units": new.get("source_units"),
        "paired": paired, "proposed_only": proposed and not baseline,
        "baseline_failed_build": proposed and not baseline and old.get("build") not in (None, "timeout", 0),
        "loss_or_unknown": baseline and not paired, "lost_build": lost_build,
        "diagnostic": diagnostic, "first_error_in_system_header": header, "proposed_failure": failure,
        "confirmed_by_repair": diagnostic and bool(missing) and preserved,
        "varargs": forms["comma"] + forms["omitted"], "omitted": forms["omitted"],
        "ellipsis_only": forms["only"], "unknown_form": forms["unknown"],
        "macro": sum(d["macro"] for d in sites.values()), "macro_omitted": sum(d["macro"] for d in missing),
        "signature_changes": paired and signatures(old) != signatures(new),
        "lost_signatures": sorted(signatures(old) - signatures(new)) if paired else [],
        "new_signatures": sorted(signatures(new) - signatures(old)) if paired else [],
        "edits": len(entry.get("edits", [])), "rebuilt": restored, "preserved": preserved,
        "baseline_tests_passed": baseline and tests,
        "both_tests_passed": paired and tests and tested(new),
        "repair_tests_passed": preserved and tests and all(map(tested, repair)),
    }


def retry(job, compiler, plugin, system):
    previous = design.LIMITS
    try:
        design.LIMITS = {key: 3 * seconds for key, seconds in previous.items()}

        return builds.run_one(job, compiler, plugin, system)
    finally:
        design.LIMITS = previous


def repeat(directory, pairs, compiler, plugin, *, require_complete=False, spec=None):
    if spec is None:
        spec = json.loads((directory / "environment.json").read_bytes())

    compiler = shutil.which(compiler)
    if not compiler or study.digest(Path(compiler)) != spec["compiler"] or study.digest(plugin) != spec["observer"]:
        raise ValueError("Unexpected compiler for rechecks")

    jobs = {job[:2]: job for job in census.schedule()}
    pending = {}
    checks = []
    with concurrent.futures.ProcessPoolExecutor(2) as pool:
        for pair in pairs:
            row = outcome(pair)
            if not (row["proposed_only"] or row["loss_or_unknown"] or row["signature_changes"]):
                continue

            job = jobs[row["package"], row["version"]]
            path = directory / ("repeat-" + units.key(pair) + ".json")
            identity = {key: pair[key] for key in ("package", "version", "arm", "dependencies", "platform")}
            if path.exists() or require_complete:
                entry = units.load(path)
                if any(entry[key] != value for key, value in identity.items()):
                    raise ValueError(f"Mismatched build recheck {path}")

                checks.append(outcome(entry))
            else:
                pending[pool.submit(retry, job, compiler, plugin, row["system"])] = path, identity

        for task in concurrent.futures.as_completed(pending):
            path, identity = pending[task]
            entry = {**identity, **task.result()}
            units.save(path, entry)
            checks.append(outcome(entry))

    return sorted(checks, key=lambda r: (r["package"], r["version"]))


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def summarize(rows):
    accepted = [r for r in rows if r["baseline"]]
    changed = [r["edits"] for r in accepted if r["edits"]]
    varargs = sum(r["varargs"] for r in accepted)
    omitted = sum(r["omitted"] for r in accepted)
    totals = {key: sum(r[key] for r in rows) for key in (
        "dependencies_checked", "dependencies_unresolved",
        "baseline", "proposed", "paired", "proposed_only", "baseline_failed_build", "loss_or_unknown", "lost_build", "diagnostic",
        "first_error_in_system_header", "confirmed_by_repair", "signature_changes", "rebuilt", "preserved", "baseline_tests_passed",
        "both_tests_passed", "repair_tests_passed",
    )}

    return {
        "selected": len(rows), "skipped": sum(bool(r["skipped"]) for r in rows), **totals,
        "baseline_by_system": collections.Counter(r["system"] for r in accepted),
        "fallback_baselines": sum(bool(r["earlier_baselines"]) for r in accepted),
        "accepted_cpp_units": sum(r["baseline_units"] for r in accepted),
        "baseline_varargs": varargs, "omitted": omitted,
        "omitted_per_1000_varargs": ratio(1000 * omitted, varargs),
        "ellipsis_only": sum(r["ellipsis_only"] for r in accepted),
        "unknown_form": sum(r["unknown_form"] for r in accepted),
        "macro": sum(r["macro"] for r in accepted), "macro_omitted": sum(r["macro_omitted"] for r in accepted),
        "edits": sum(changed), "median_edits": statistics.median(changed) if changed else None,
        "max_edits": max(changed, default=None),
    }


def conditional_upper(population, sample, accepted, failures):
    if not accepted:
        return None

    return max(study.upper(n, accepted, failures) / n for n in range(accepted, population - sample + accepted + 1))


def analyze(manifest, sweep):
    directory = design.ROOT / sweep["directory"]
    path = directory / "pairs.jsonl"
    spec = json.loads((directory / "environment.json").read_bytes())
    if units.key(spec) != directory.name or any(sweep.get(k) != v for k, v in spec.items()):
        raise ValueError("Mismatched build environment")

    if study.digest(design.ROOT / "plan.json") != spec["plan"] or study.digest(path) != sweep["pairs_sha256"]:
        raise ValueError("Changed build experiment")

    with path.open() as stream:
        pairs = list(map(json.loads, stream))

    if sorted([r["package"], r["version"], r["arm"]] for r in pairs) != sorted(manifest["rows"]):
        raise ValueError("Incomplete build sample")

    rows = [outcome(pair) for pair in pairs]
    groups = {arm: summarize([r for r in rows if r["arm"] == arm]) for arm in ("random", "small_cmake", "control")}
    primary = groups["random"]
    population = manifest["population"]
    n = primary["selected"]
    eligible = primary["baseline"]
    failures = primary["loss_or_unknown"]
    upper = conditional_upper(population, n, eligible, failures)
    causes = collections.Counter()
    for pair, row in zip(pairs, rows):
        if row["arm"] != "random" or row["baseline"]:
            continue

        old = pair.get("baseline", {})
        if row["skipped"]:
            reason = row["skipped"].split()[0]
        elif "timeout" in (old.get("configure"), old.get("build")):
            reason = "timeout"
        elif "build" not in old:
            reason = "configuration_or_driver_failure"
        elif old["build"]:
            reason = "baseline_build_failed"
        elif not old.get("units") and not old.get("mismatched_modes"):
            reason = "no_verified_cpp_units"
        elif old.get("source_units") == 0 and not old.get("mismatched_modes"):
            reason = "generated_units_only"
        else:
            reason = "unverified_cpp_mode"

        causes[reason] += 1

    return rows, {
        "experiment": sweep, "groups": groups, "missing_baselines": causes,
        "selection": "random cluster representatives only for inference",
        "comparison": "same observed C++ translation unit paths and two successful builds",
        "compiled_varargs": "local variadic functions with a preceding parameter, including headers and macro expansions, excluding ellipsis-only and unknown forms",
        "type_comparison": "canonical signatures of local variadic FunctionDecl nodes in successful translation units",
        "tests": "zero exit status with positive CTest, Meson or PASS output",
        "confidence": 0.95, "conditional_on": "fixed build outcomes in this environment",
        "method": "maximum one-sided exact hypergeometric upper fraction over feasible baseline population sizes",
        "fraction": ratio(failures, eligible), "upper_fraction": upper,
        "threshold": design.PLAN["threshold"], "below_threshold": upper is not None and upper < design.PLAN["threshold"],
        "all_missing_affected_upper_fraction": study.upper(population, n, n - primary["paired"]) / population,
    }
