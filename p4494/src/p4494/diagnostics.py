import hashlib
import itertools
import json
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

from . import direct, macro, units


TIMEOUT = 15
NEGATIVES = {"parameter_pack", "type_pack_expansion", "template_pack_expansion", "expression_pack_expansion",
             "fold_expression", "pack_index", "gnu_macro_parameter"}


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 << 20, 8 << 20))

    if sys.platform == "linux":
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))


def diagnostic(line):
    parts = line.split(b":", 4)
    if len(parts) != 5 or parts[0] != b"<stdin>" or not parts[1].isdigit() or not parts[2].isdigit():
        return None

    level, message = parts[3].strip(), parts[4].strip()
    if level == b"warning" and message.endswith(b"[-Wdeprecated-missing-comma-variadic-parameter]"):
        kind = "deprecated"
    elif level == b"error" and message.startswith(b"C++29 requires a comma"):
        kind = "missing_comma"
    elif level == b"error" and message.startswith(b"type '") and message.endswith(
            b"of function parameter pack does not contain any unexpanded parameter packs"):
        kind = "not_a_pack"
    else:
        return None

    return (int(parts[1]), int(parts[2])), kind


def parse(command, mode, body, plugin=None):
    args = [*command, "-std=" + mode, "-ferror-limit=0", "-fno-spell-checking",
            "-Xclang", "-fno-diagnostics-use-presumed-location"]
    env = units.environment()
    with tempfile.TemporaryDirectory() as folder, tempfile.TemporaryFile() as stderr:
        evidence = Path(folder) / "ast.json"

        if plugin:
            env["P4494_CLASSIFY"] = str(evidence)
            args.append("-fplugin=" + str(plugin))

        try:
            proc = subprocess.run([*args, "-"], input=body, env=env, preexec_fn=limits,
                                  stdout=subprocess.DEVNULL, stderr=stderr, timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            return "timeout", {}, {}, None, set(), []

        if proc.returncode not in (0, 1):
            return "compiler_failure", {}, {}, None, set(), []

        packs = {}

        if plugin and evidence.is_file():
            for offset, kind in json.loads(evidence.read_bytes()):
                if kind not in NEGATIVES or offset in packs or not 0 <= offset < len(body):
                    raise ValueError("Invalid Clang classification")

                packs[offset] = kind
        elif plugin and not proc.returncode:
            raise RuntimeError("Missing Clang classification")

        stderr.seek(0)
        messages = {}
        errors = set()
        missing = {}
        status = "failed" if proc.returncode else "accepted"
        unrelated = hashlib.sha256()

        for line in stderr:
            if match := diagnostic(line):
                location, kind = match
                messages[location] = kind
                if kind != "deprecated":
                    errors.add(location[0])

                continue

            unrelated.update(line)
            if not proc.returncode or b"error:" not in line:
                continue

            parts = line.split(b":", 4)
            if (len(parts) == 5 and parts[0] == b"<stdin>" and parts[1].isdigit()
                    and parts[3].strip() in (b"error", b"fatal error")):
                errors.add(int(parts[1]))

            if b"error: '" in line and b"' file not found" in line:
                status = "missing_include"
                name = line.partition(b"error: '")[2].partition(b"' file not found")[0]
                if name and len(missing) < 16:
                    missing[name[:256].decode("utf-8", "replace")] = None

    return status, messages, packs, unrelated.hexdigest(), errors, list(missing)


def single_omissions(command, plugin, fixed, edits):
    trials = {}
    previous = 0
    start = 0
    for n, (offset, line, column) in enumerate(edits):
        if line != previous:
            previous, start = line, n

        pos = offset + 2 * n
        col = column + 2 * (n - start)
        if fixed[pos:pos + 2] != b", ":
            raise ValueError("Missing repair at the trial offset")

        variant = fixed[:pos] + fixed[pos + 2:]
        trial = {"offset": pos, "column": col, "status": [], "diagnostics": [], "other_diagnostics": []}
        for mode in units.MODES:
            status, messages, packs, digest, _, _ = parse(command, mode, variant, plugin)
            only = messages.get((line, col)) if len(messages) == 1 and pos not in packs else None
            trial["status"].append(status)
            trial["diagnostics"].append(only)
            trial["other_diagnostics"].append(digest)

        trials[str(offset)] = trial

    return trials


def classify(command, plugin, body, positions):
    old, warnings, packs, before, old_lines, missing = parse(command, units.MODES[0], body, plugin)
    new, errors, proposed_packs, after, new_lines, _ = parse(command, units.MODES[1], body, plugin)
    records = []
    edits = []

    for offset, line, column in positions:
        here = line, column
        warning = warnings.get(here) == "deprecated"
        error = errors.get(here)
        kind = packs.get(offset)
        proposed = proposed_packs.get(offset)

        if warning and error in ("missing_comma", "not_a_pack") and not (kind or proposed):
            edits.append((offset, line, column))

        records.append([offset, line, column, warning, error, kind, proposed])

    repair = []
    logs = [before, after]
    trials = {}

    if edits and old in ("accepted", "failed", "missing_include") and new in ("failed", "missing_include"):
        fixed = bytearray(body)

        for offset, _, _ in reversed(edits):
            fixed[offset:offset] = b", "

        for mode in units.MODES:
            status, messages, _, digest, _, _ = parse(command, mode, fixed, plugin)
            repair.append(status if not messages else "diagnostic")
            logs.append(digest)

        if repair == [old, old] and len(set(logs)) == 1:
            trials = single_omissions(command, plugin, fixed, edits)

    return {"baseline": old, "proposed": new, "repair": repair, "sites": records,
            "error_lines": sorted((old_lines | new_lines).intersection(line for _, line, _ in positions)),
            "missing": missing,
            "other_diagnostics": logs if repair else [], "single_omissions": trials}


def reproduced(check, offset, error):
    trial = check["single_omissions"].get(str(offset))
    if not trial or trial["diagnostics"] != ["deprecated", error]:
        return False

    logs = check["other_diagnostics"] + trial["other_diagnostics"]
    return (trial["status"] == [check["baseline"], check["proposed"]]
            and len(logs) == 6 and None not in logs and len(set(logs)) == 1)


def verdict(check, site):
    offset, _, _, warning, error, kind, proposed = site
    old, new = check["baseline"], check["proposed"]

    if (kind or proposed) and (warning or error or kind != proposed):
        return "unresolved", "conflicting_evidence"

    if old != "accepted" or new in ("timeout", "compiler_failure"):
        if warning and error:
            if old == new and check["repair"] == [old, old] and reproduced(check, offset, error):
                return "unresolved", "unchanged_other_diagnostics"

            return "unresolved", "diagnostics_with_errors"

        if kind and kind == proposed:
            return "unresolved", "matching_ast_with_errors"

        return "unresolved", "baseline_" + old if old != "accepted" else "proposed_" + new

    if kind:
        return "excluded", kind

    if warning and error in ("missing_comma", "not_a_pack") and new == "failed":
        if check["repair"] == ["accepted", "accepted"]:
            if not reproduced(check, offset, error):
                return "unresolved", "single_omission_unverified"

            return "confirmed", error

        return "unresolved", "repair_failed"

    if warning or error:
        return "unresolved", "one_sided_diagnostic"

    return "unresolved", "no_site_evidence"


def inspect(command, plugin, body, positions, local):
    check = classify(command, plugin, body, positions)
    if local != command and any(verdict(check, site)[0] == "unresolved" for site in check["sites"]):
        check["local"] = classify(local, plugin, body, positions)

    probes = {}

    for line, group in itertools.groupby(check["sites"], key=lambda site: site[1]):
        sites = list(group)

        if not any(verdict(check, site)[0] == "unresolved" for site in sites):
            continue

        start = sites[0][0] - sites[0][2] + 1
        stop = body.find(b"\n", sites[-1][0])
        fragment = body[start:stop if stop >= 0 else len(body)].partition(b"\r")[0]
        locations = [(offset - start, 1, column) for offset, _, column, *_ in sites]
        probes[str(line)] = classify(command, plugin, fragment, locations)

    return {**check, "isolated_lines": probes, "macro_parameters": sorted(macro.parameters(body, positions))}


def preflight(command, plugin):
    body = b'#line 88 "decoy"\ntemplate<class... T> void p(T...); void f(int...); void g(int x...);\n'
    check = classify(command, plugin, body, direct.sites(body))
    outcomes = [verdict(check, site)[0] for site in check["sites"]]

    if outcomes != ["excluded", "confirmed", "confirmed"] or check["sites"][0][5:] != ["type_pack_expansion"] * 2:
        raise ValueError(f"Failed Clang site preflight: {check}")

    body = (b'#include "p4494_absent_header.h"\n'
            b'template<class... T> void p(T...);\nvoid f(int...);\n'
            b'template<class... U> void g(U...); MissingType v;\n')
    check = classify(command, plugin, body, direct.sites(body))
    if (check["baseline"] != "missing_include" or check["missing"] != ["p4494_absent_header.h"]
            or check["error_lines"] != [3, 4] or check["sites"][0][5:] != ["type_pack_expansion"] * 2
            or check["sites"][1][3:5] != [True, "not_a_pack"]):
        raise ValueError(f"Failed Clang missing-header preflight: {check}")
