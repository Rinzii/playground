import collections
import concurrent.futures
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import audit, census, diagnostics, direct, observe, study, targets, units


def validate(check, count):
    if len(check["sites"]) != count:
        raise ValueError("Incomplete candidate file")

    previous = -1
    last = (0, 0)
    fallback = collections.defaultdict(list)
    pending = set()

    for site in check["sites"]:
        offset, line, column, warning, error, kind, proposed = site
        if offset <= previous or min(line, column) < 1 or (line, column) <= last:
            raise ValueError("Invalid or duplicate candidate position")

        if type(warning) is not bool or error not in (None, "not_a_pack", "missing_comma") or (
                any(k is not None and k not in diagnostics.NEGATIVES for k in (kind, proposed))):
            raise ValueError("Unexpected diagnostic evidence")

        previous, last = offset, (line, column)
        fallback[str(line)].append([column - 1, 1, column])

        if diagnostics.verdict(check, site)[0] == "unresolved":
            pending.add(str(line))

    if check["isolated_lines"].keys() != pending:
        raise ValueError("Missing isolated line checks")

    for key, probe in check["isolated_lines"].items():
        if [site[:3] for site in probe["sites"]] != fallback[key]:
            raise ValueError("Mismatched line positions")


def examine(job, wanted, command, plugin, directory):
    path = directory / (units.key(job) + ".json")
    if path.exists():
        return

    checks = {}

    for _, digest, body, positions in direct.files(job, wanted):
        check = diagnostics.inspect(command, plugin, body, positions)
        validate(check, len(positions))
        checks[digest] = check

    units.save(path, checks)


def collect(jobs, directory):
    checks = {}

    for job, wanted in jobs:
        path = directory / (units.key(job) + ".json")
        entries = units.load(path)
        expected = dict(wanted.values())
        if entries.keys() != expected.keys() or checks.keys() & entries.keys():
            raise ValueError(f"Changed or duplicated contents in {path}")

        for digest, check in entries.items():
            validate(check, expected[digest])

        checks.update(entries)

    return checks


def summarize(manifest, checks, directory, spec):
    coverage = manifest["coverage"]
    if len(checks) != coverage["distinct_files"] or sum(len(c["sites"]) for c in checks.values()) != coverage["distinct_sites"]:
        raise ValueError("Incomplete distinct-site coverage")

    totals = collections.Counter(confirmed=0, excluded=0, unresolved=0)
    reasons = collections.Counter()
    distinct = totals.copy()
    isolated = collections.Counter()
    scopes = collections.defaultdict(collections.Counter)
    packages = set()
    files = 0

    for check in checks.values():
        distinct.update(diagnostics.verdict(check, site)[0] for site in check["sites"])

    ledger = directory / "sites.jsonl"
    with tempfile.NamedTemporaryFile(dir=directory, delete_on_close=False) as stream:
        for package, version, path, digest, _ in manifest["files"]:
            check = checks[digest]
            scope = census.scope(path)
            probes = {(int(line), site[2]): diagnostics.verdict(probe, site)
                      for line, probe in check["isolated_lines"].items() for site in probe["sites"]}
            found = False

            for site in check["sites"]:
                offset, line, column, warning, error, kind, proposed = site
                status, reason = diagnostics.verdict(check, site)
                totals[status] += 1
                reasons[reason] += 1
                scopes[scope][status] += 1

                if status == "confirmed":
                    found = True

                probe = probes.get((line, column)) if status == "unresolved" else None
                if probe:
                    isolated[probe[0]] += 1

                row = {"package": package, "version": version, "path": path, "sha256": digest,
                       "offset": offset, "line": line, "column": column, "status": status, "reason": reason,
                       "baseline": check["baseline"], "proposed": check["proposed"], "repair": check["repair"],
                       "warning": warning, "error": error, "baseline_ast": kind, "proposed_ast": proposed,
                       "isolated_line": probe}
                stream.write(targets.encode(row) + b"\n")

            if found:
                packages.add(package)
                files += 1

        if any(scopes[key].total() != values["sites"] for key, values in coverage["scopes"].items()):
            raise ValueError("Incomplete path-weighted coverage")

        stream.close()
        checksum = study.digest(Path(stream.name))
        if ledger.exists():
            if study.digest(ledger) != checksum:
                raise ValueError("Changed site ledger")
        else:
            os.link(stream.name, ledger)

    return {
        "paper": "P4494R0", "snapshot": manifest["snapshot"], "experiment": spec, "coverage": coverage,
        "unit": "raw direct ellipsis by source package, version, path and byte offset",
        "context": "standalone C++ with compiler and system includes, one pass per unique file digest in both modes",
        "confirmed": "accepted C++26, warning and proposed error at the same site, file accepted in both modes after comma insertions",
        "excluded": "matching evidence of another construct in both modes with an accepted C++26 file",
        "scope_limits": ["unseen macro expansions", "inactive branches", "generated code", "package build configurations"],
        "positions": "zero-based byte offset, one-based physical line and byte column",
        "sites_sha256": checksum, "occurrences": totals.total(), "verdicts": totals, "reasons": reasons,
        "distinct_site_verdicts": distinct, "scopes": scopes, "confirmed_files": files, "confirmed_packages": len(packages),
        "isolated_line_checks_on_unresolved": isolated, "isolated_checks_included_in_confirmed": False,
        "all_candidates_resolved": not totals["unresolved"],
        "source_gaps": coverage["gap_versions"],
    }


def run(compiler, shard=None, merge=False):
    driver = shutil.which(compiler or "")
    if not driver:
        raise FileNotFoundError("Set P4494_CLANG to the built fork")

    manifest = targets.load() if merge or shard or targets.PATH.exists() else targets.create()
    plugin = Path(os.environ["P4494_CLASSIFIER"]) if "P4494_CLASSIFIER" in os.environ else observe.build(driver, "classify")
    jobs = targets.jobs(manifest, shard)

    with tempfile.TemporaryDirectory() as folder:
        command, spec = units.configure(driver, Path(folder) / "includes.json")
        del spec["max_archive_bytes"]
        spec.update(timeout_seconds=diagnostics.TIMEOUT, classifier=study.digest(plugin), lexer=study.digest(study.build()),
                    targets=manifest["files_sha256"], modes=list(units.MODES),
                    driver=study.digest(Path(__file__)),
                    sources={module.__name__: study.digest(Path(module.__file__))
                             for module in (direct, diagnostics, targets)})
        directory = targets.BASE / units.key(spec)
        directory.mkdir(exist_ok=True)
        diagnostics.preflight(command, plugin)

        if not merge:
            workers = min(8, os.process_cpu_count() or 1)
            with concurrent.futures.ProcessPoolExecutor(workers) as pool:
                tasks = [pool.submit(examine, job, wanted, command, plugin, directory) for job, wanted in jobs]

                for n, task in enumerate(concurrent.futures.as_completed(tasks), 1):
                    task.result()

                    if n % 25 == 0 or n == len(jobs):
                        print(n, len(jobs), "versions", flush=True)

    if study.digest(Path(driver)) != spec["compiler_sha256"] or study.digest(plugin) != spec["classifier"]:
        raise ValueError("Changed Clang or classifier")

    checks = collect(jobs, directory)
    if shard is not None:
        return {"shard": shard, "directory": directory.name, "files": len(checks),
                "sites": sum(len(c["sites"]) for c in checks.values())}

    summary = summarize(manifest, checks, directory, spec)
    audit.save(directory / "summary.json", json.dumps(summary, indent=2, sort_keys=True).encode())

    return summary
