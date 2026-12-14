import collections
import concurrent.futures
import json
import os
import shutil
import tempfile
from pathlib import Path

from . import audit, census, deps, diagnostics, direct, headers, includes, macro, observe, study, targets, units


def validate(check, count, *, local=False):
    if len(check["sites"]) != count:
        raise ValueError("Incomplete candidate file")

    previous = -1
    last = (0, 0)
    fallback = collections.defaultdict(list)
    pending = set()
    trials = check["single_omissions"]
    required = check["repair"] == [check["baseline"]] * 2 and len(set(check["other_diagnostics"])) == 1
    on_line = collections.Counter()
    edits = 0

    for site in check["sites"]:
        offset, line, column, warning, error, kind, proposed = site
        if offset <= previous or min(line, column) < 1 or (line, column) <= last:
            raise ValueError("Invalid or duplicate candidate position")

        if type(warning) is not bool or error not in (None, "not_a_pack", "missing_comma") or (
                any(k is not None and k not in diagnostics.NEGATIVES for k in (kind, proposed))):
            raise ValueError("Unexpected diagnostic evidence")

        previous, last = offset, (line, column)
        fallback[str(line)].append([column - 1, 1, column])

        if required and warning and error and not (kind or proposed):
            trial = trials.get(str(offset))
            if (not trial or trial["offset"] != offset + 2 * edits
                    or trial["column"] != column + 2 * on_line[line]):
                raise ValueError("Missing or misplaced single-omission trial")

            on_line[line] += 1
            edits += 1

        if diagnostics.verdict(check, site)[0] == "unresolved":
            pending.add(str(line))

    if edits != len(trials):
        raise ValueError("Unexpected single-omission trial")

    if not set(check["error_lines"]).issubset(site[1] for site in check["sites"]):
        raise ValueError("Unexpected error location")

    if local:
        return

    if not set(check["macro_parameters"]).issubset(site[0] for site in check["sites"]):
        raise ValueError("Unexpected macro parameter location")

    if "local" in check:
        headers = check["local"]
        validate(headers, count, local=True)
        if any(a[:3] != b[:3] for a, b in zip(headers["sites"], check["sites"])):
            raise ValueError("Mismatched package-header positions")

    if check["isolated_lines"].keys() != pending:
        raise ValueError("Missing isolated line checks")

    for key, probe in check["isolated_lines"].items():
        validate(probe, len(fallback[key]), local=True)
        if [site[:3] for site in probe["sites"]] != fallback[key]:
            raise ValueError("Mismatched line positions")


def dependencies(command, staging, roots):
    if not roots:
        return command, []

    args = command.copy()
    slot = args.index("-ivfsoverlay") + 1
    spec = json.loads(Path(args[slot]).read_bytes())
    if spec.get("redirecting-with") != "redirect-only":
        raise ValueError("Expected a restricted system include overlay")

    search = []
    for n, root in enumerate(roots):
        virtual = f"/__debian__/{n}/"
        spec["roots"].append({"type": "directory-remap", "name": virtual, "use-external-name": False,
                              "external-contents": str(root)})
        search.extend(["-idirafter", virtual])

    overlay = staging / "dependencies.json"
    overlay.write_text(json.dumps(spec))
    args[slot] = str(overlay)

    return args, search


def examine(job, wanted, command, plugin, directory, development, roots, pool=None):
    checkpoint = directory / (units.key(job) + ".json")
    search_paths = [root.relative_to(development).as_posix() for root in roots]
    if checkpoint.exists():
        if units.load(checkpoint)["search_paths"] != search_paths:
            raise ValueError(f"Changed header search paths for {job[:2]}")

        return

    checks = {}
    gaps = collections.Counter()
    pending = {}

    def receive():
        done, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
        for task in done:
            name, sha = pending.pop(task)
            checks[name] = {**task.result(), "sha256": sha}

    with tempfile.TemporaryDirectory() as staging:
        base, search = dependencies(command, Path(staging), roots)
        sources = Path(staging) / "src"
        sources.mkdir()
        index = None
        locations = {}

        for path, digest, body, positions in direct.files(job, wanted, sources, gaps, locations):
            if index is None:
                index = includes.index(sources)

            local = includes.command(base, sources, index, locations.get(path, path), body) + search
            if pool is None:
                check = diagnostics.inspect(command, plugin, body, positions, local)
                checks[path] = {**check, "sha256": digest}
            else:
                pending[pool.submit(diagnostics.inspect, command, plugin, body, positions, local)] = path, digest

                if len(pending) >= 12:
                    receive()

        while pending:
            receive()

    for name, check in checks.items():
        validate(check, wanted[name][1])

    units.save(checkpoint, {"files": checks, "header_gaps": gaps, "search_paths": search_paths})


def collect(jobs, directory):
    checks = {}
    gaps = collections.Counter()

    for job, wanted in jobs:
        path = directory / (units.key(job) + ".json")
        checkpoint = units.load(path)
        gaps.update(checkpoint["header_gaps"])
        entries = checkpoint["files"]
        if entries.keys() != wanted.keys():
            raise ValueError(f"Changed candidate paths in {path}")

        for name, check in entries.items():
            identity = (*job[:2], name)
            digest, count = wanted[name]
            if identity in checks or check["sha256"] != digest:
                raise ValueError(f"Changed or duplicated candidate in {path}")

            validate(check, count)
            check["search_paths"] = checkpoint["search_paths"]
            checks[identity] = check

    return checks, gaps


def resolve(check, index):
    original = diagnostics.verdict(check, check["sites"][index])
    if "local" not in check:
        return original, "system", check

    local = check["local"]
    contextual = diagnostics.verdict(local, local["sites"][index])
    a, b = check["sites"][index], local["sites"][index]
    if (any(a[3:5]) and any(b[5:])) or (any(b[3:5]) and any(a[5:])):
        return ("unresolved", "context_disagreement"), "package", local

    if original[0] != "unresolved":
        if contextual[0] not in (original[0], "unresolved"):
            return ("unresolved", "context_disagreement"), "system", check

        return original, "system", check

    if contextual[0] != "unresolved" or contextual[1] in ("unchanged_other_diagnostics", "matching_ast_with_errors"):
        return contextual, "package", local

    if original[1] == "baseline_missing_include" and contextual[1] not in (
            "baseline_missing_include", "baseline_timeout", "baseline_compiler_failure"):
        return contextual, "package", local

    return original, "system", check


def site_exclusion(check, index, probe):
    offset, line = check["sites"][index][:2]
    contexts = [("system", check)]
    if "local" in check:
        contexts.insert(0, ("package", check["local"]))

    kinds = set()
    for _, c in contexts:
        _, _, _, warning, error, kind, other = c["sites"][index]
        if warning or error or kind != other:
            return None

        if kind:
            kinds.add(kind)

    if len(kinds) > 1 or probe and probe[0] == "confirmed":
        return None

    if (offset in check["macro_parameters"] and probe == ("excluded", "gnu_macro_parameter")
            and kinds <= {"gnu_macro_parameter"}):
        return "macro_parameter", "system", check

    for context, c in contexts:
        kind = c["sites"][index][5]
        if kind and line not in c["error_lines"] and c["baseline"] in ("failed", "missing_include"):
            return kind, context, c

    return None


def summarize(manifest, checks, directory, spec, gaps):
    coverage = manifest["coverage"]
    if len(checks) != len(manifest["files"]):
        raise ValueError("Incomplete file coverage")

    totals = collections.Counter(confirmed=0, excluded=0, unresolved=0)
    reasons = collections.Counter()
    distinct = collections.defaultdict(set)
    system = totals.copy()
    local = totals.copy()
    whole = totals.copy()
    totals["site_excluded"] = 0
    missing = collections.Counter()
    methods = collections.Counter()
    with_deps = {}
    isolated = collections.Counter()
    scopes = collections.defaultdict(collections.Counter)
    packages = set()
    files = 0

    ledger = directory / "sites.jsonl"
    with tempfile.NamedTemporaryFile(dir=directory, delete_on_close=False) as stream:
        for package, version, path, digest, _ in manifest["files"]:
            check = checks[package, version, path]
            scope = census.scope(path)
            if check["search_paths"]:
                with_deps[package, version] = check["search_paths"]

            probes = {(int(line), site[2]): diagnostics.verdict(probe, site)
                      for line, probe in check["isolated_lines"].items() for site in probe["sites"]}
            found = False

            for index, site in enumerate(check["sites"]):
                (status, reason), context, selected = resolve(check, index)
                whole[status] += 1
                strict = status, reason
                probe = probes.get(tuple(site[1:3])) if status == "unresolved" else None
                if status == "unresolved":
                    extra = site_exclusion(check, index, probe)
                    if extra:
                        reason, context, selected = extra
                        status = "site_excluded"
                        methods[reason] += 1
                        reason = "site_" + reason

                offset, line, column, warning, error, kind, proposed = selected["sites"][index]
                original = diagnostics.verdict(check, site)
                system[original[0]] += 1
                distinct[digest, offset].add(status)
                totals[status] += 1
                reasons[reason] += 1
                scopes[scope][status] += 1

                contextual = None
                if "local" in check:
                    contextual = diagnostics.verdict(check["local"], check["local"]["sites"][index])
                    local[contextual[0]] += 1

                if status == "confirmed":
                    found = True

                if status == "unresolved" and probe:
                    isolated[probe[0]] += 1

                if status == "unresolved" and selected["missing"]:
                    missing[selected["missing"][0]] += 1

                row = {"package": package, "version": version, "path": path, "sha256": digest,
                       "offset": offset, "line": line, "column": column, "status": status, "reason": reason,
                       "whole_file": strict, "same_line_error": line in selected["error_lines"],
                       "missing_header": next(iter(selected["missing"]), None),
                       "dependency_roots": len(check["search_paths"]),
                       "context": context, "system": original, "package_headers": contextual,
                       "baseline": selected["baseline"], "proposed": selected["proposed"], "repair": selected["repair"],
                       "warning": warning, "error": error, "baseline_ast": kind, "proposed_ast": proposed,
                       "single_omission": selected["single_omissions"].get(str(offset)),
                       "isolated_line": probe, "other_diagnostics": selected["other_diagnostics"]}
                stream.write(targets.encode(row) + b"\n")

            if found:
                packages.add(package)
                files += 1

        if len(distinct) != coverage["distinct_sites"]:
            raise ValueError("Incomplete distinct-site coverage")

        if any(scopes[key].total() != values["sites"] for key, values in coverage["scopes"].items()):
            raise ValueError("Incomplete path-weighted coverage")

        stream.close()
        checksum = study.digest(Path(stream.name))
        if ledger.exists():
            if study.digest(ledger) != checksum:
                raise ValueError("Changed site ledger")
        else:
            os.link(stream.name, ledger)

    verdicts = collections.Counter(next(iter(v)) if len(v) == 1 else "mixed" for v in distinct.values())

    return {
        "paper": "P4494R0", "snapshot": manifest["snapshot"], "experiment": spec, "coverage": coverage,
        "unit": "raw direct ellipsis by source package, version, path and byte offset",
        "context": "each source path in both modes with system includes, retry with package and Debian development headers",
        "system_only": system, "package_header_rechecks": local, "header_gaps": gaps,
        "versions_with_dependency_roots": len(with_deps), "whole_file_verdicts": whole,
        "dependency_paths_sha256": units.key([[*key, paths] for key, paths in sorted(with_deps.items())]),
        "site_exclusions": methods, "unresolved_first_missing_header": missing.most_common(50),
        "confirmed": "accepted C++26, warning and proposed error at the site, both repairs accepted, reproduced with only this comma missing",
        "single_omission": "remove one inserted comma and space, require the sole target diagnostic in each mode and identical other diagnostics across six parses",
        "excluded": "matching evidence of another construct in both modes with an accepted C++26 file",
        "site_excluded": "same non-target construct at the byte offset in both modes without same-line errors, or an exact named macro parameter verified separately by both preprocessors",
        "scope_limits": ["unseen macro expansions", "inactive branches", "generated code", "package build configurations"],
        "positions": "zero-based byte offset, one-based physical line and byte column",
        "sites_sha256": checksum, "occurrences": totals.total(), "verdicts": totals, "reasons": reasons,
        "distinct_site_verdicts": verdicts, "scopes": scopes, "confirmed_files": files, "confirmed_packages": len(packages),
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
        spec["partitions"] = int(os.environ.get("P4494_SHARDS", "40")) if merge else shard[1] if shard else 1
        spec.update(timeout_seconds=diagnostics.TIMEOUT, classifier=study.digest(plugin), lexer=study.digest(study.build()),
                    targets=manifest["files_sha256"], modes=list(units.MODES),
                    driver=study.digest(Path(__file__)),
                    sources={module.__name__: study.digest(Path(module.__file__))
                             for module in (deps, direct, diagnostics, headers, includes, macro, targets)})
        directory = targets.BASE / units.key(spec)
        directory.mkdir(exist_ok=True)
        diagnostics.preflight(command, plugin)

        if not merge:
            development = Path(folder) / "development"
            development.mkdir()
            roots = headers.prepare(jobs, development)
            workers = min(8, os.process_cpu_count() or 1)
            with concurrent.futures.ProcessPoolExecutor(workers) as pool:
                tasks = []
                for job, wanted in jobs:
                    args = job, wanted, command, plugin, directory, development, roots[job[:2]]
                    if len(wanted) >= 350:
                        examine(*args, pool=pool)
                        print(job[0], len(wanted), "files", flush=True)
                    else:
                        tasks.append(args)

                pending = [pool.submit(examine, *args) for args in tasks]
                for n, task in enumerate(concurrent.futures.as_completed(pending), len(jobs) - len(tasks) + 1):
                    task.result()

                    if n % 25 == 0 or n == len(jobs):
                        print(n, len(jobs), "versions", flush=True)

    if study.digest(Path(driver)) != spec["compiler_sha256"] or study.digest(plugin) != spec["classifier"]:
        raise ValueError("Changed Clang or classifier")

    checks, gaps = collect(jobs, directory)
    if shard is not None:
        return {"shard": shard, "directory": directory.name, "files": len(checks),
                "sites": sum(len(c["sites"]) for c in checks.values())}

    summary = summarize(manifest, checks, directory, spec, gaps)
    audit.save(directory / "summary.json", json.dumps(summary, indent=2, sort_keys=True).encode())

    return summary
