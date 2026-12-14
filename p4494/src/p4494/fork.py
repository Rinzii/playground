import hashlib
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import census
from .audit import standalone
from .fetch import get_archive


REVISION = "5c170135b4dd2b6a3d561967631421bfb67e42fd"
AFFECTED = (
    "void unnamed(int...);",
    "void named(int x...);",
    "using F = void(int...);",
    "template<class... Ts> void mixed(Ts......);",
    "void abbreviated(auto......);",
    "void macro(int REST);",
    "void conditional(int ...\n#if 1\n);\n#endif",
)
UNCHANGED = (
    "template<class... Ts> void pack(Ts...);",
    "void deduced(auto...);",
    "void comma(int, ...);",
    "void alone(...);",
    "void both(auto..., ...);",
    "template<class... T> void member(int T::*...);",
    "template<class... T> void chained(int T::*const &...);",
)


def compile_source(compiler, standard, source, *flags):
    command = [compiler, "-std=" + standard, "-x", "c++", "-fsyntax-only", "-ferror-limit=0",
               "-Wdeprecated-missing-comma-variadic-parameter", "-fno-caret-diagnostics", "-fno-color-diagnostics",
               *flags, "-"]
    return subprocess.run(command, input=source, text=True, capture_output=True)


def check(compiler, clauses, standard, repaired):
    declarations = list(AFFECTED)
    for i, clause in enumerate(clauses):
        if not standalone(clause):
            raise ValueError(f"Unexpected parameter list {clause!r}")

        declarations.append(f"void probe{i}{clause};")

    lines = [*UNCHANGED, "#define REST ..."]
    expected = {}
    for declaration in declarations:
        offset = declaration.rindex("..." if "..." in declaration else "REST")
        expected[len(lines) + 1] = offset + 1
        if repaired:
            declaration = declaration[:offset] + ", " + declaration[offset:]

        lines.extend(declaration.splitlines())

    source = "\n".join(lines) + "\n"
    trial = compile_source(compiler, standard, source, "-Wno-ambiguous-ellipsis")
    if repaired:
        if trial.returncode or trial.stderr:
            raise RuntimeError(trial.stderr or "Migrated declarations failed")

        return

    for message in trial.stderr.splitlines():
        if message.endswith(": note: expanded from macro 'REST'"):
            continue

        if standard == "c++26":
            valid = ": warning:" in message and "[-Wdeprecated-missing-comma-variadic-parameter]" in message
        else:
            valid = ": error:" in message and ("C++29 requires a comma" in message or
                                               "does not contain any unexpanded parameter packs" in message)

        if not valid or not message.startswith("<stdin>:"):
            raise RuntimeError(message)

        _, line, column, _ = message.split(":", 3)
        if expected.pop(int(line), None) != int(column):
            raise RuntimeError(message)

    if expected or trial.returncode != int(standard == "c++2d"):
        raise RuntimeError(f"Unexpected {standard} outcome, missing {sorted(expected)}")


def binding_type(compiler, standard, repaired):
    separator = ", " if repaired else ""
    types = {"varargs": "int(int, ...), double(double, ...)", "expanded": "int(int, double), double(int, double)"}
    for name, expected in types.items():
        source = f"""template<class...> struct Types {{}};
struct Pair {{ int first; double second; }};
template<class T> void inspect(T x) {{
    auto [...v] = x;
    using R = Types<decltype(v)(decltype(v){separator}...)...>;
    static_assert(__is_same(R, Types<{expected}>));
}}
template void inspect(Pair);
"""
        flags = ["-Wno-deprecated-missing-comma-variadic-parameter"] if standard == "c++26" and not repaired else []
        trial = compile_source(compiler, standard, source, *flags)
        if not trial.returncode and not trial.stderr:
            return name

        if repaired or "static assertion failed" not in trial.stderr:
            raise RuntimeError(trial.stderr or "Structured binding probe failed")

    raise RuntimeError(trial.stderr)


def verify(compiler, probes):
    version = subprocess.check_output([compiler, "--version"], text=True).splitlines()[0]
    if REVISION not in version:
        raise RuntimeError(f"Expected {REVISION}, got {version}")

    if not probes:
        raise ValueError("No Debian declarations to check")

    with open(shutil.which(compiler), "rb") as binary:
        checksum = hashlib.file_digest(binary, "sha256").hexdigest()

    expected = {"c++26": "varargs", "c++2d": "expanded"}
    observed = {}
    for standard in expected:
        for repaired in (False, True):
            check(compiler, sorted(probes), standard, repaired)

        observed[standard] = binding_type(compiler, standard, False)
        binding_type(compiler, standard, True)

    if observed != expected:
        raise ValueError(f"Unexpected structured binding types: {observed}")

    return {
        "compiler": version,
        "compiler_sha256": checksum,
        "revision": REVISION,
        "examples": sum(map(len, probes.values())),
        "distinct_parameter_lists": len(probes),
        "original": {"c++26_warnings": len(probes), "c++2d_errors": len(probes)},
        "repaired": {"c++26_clean": len(probes), "c++2d_clean": len(probes)},
        "synthetic": {"affected": len(AFFECTED), "unaffected": len(UNCHANGED)},
        "structured_binding": {"expected": expected, "observed": observed, "matches": expected == observed,
                               "repaired_both_modes": "varargs"},
    }


def source(job, digest):
    for archive in job[2]:
        if ".tar." not in archive[0]:
            continue

        with get_archive(*archive) as stream, tarfile.open(fileobj=stream, stream=True) as tree:
            for path, body in census.members(tree, job[0], "", set()):
                if body and path.endswith(census.CXX) and hashlib.sha256(body).hexdigest() == digest:
                    return body

    raise ValueError(f"Missing compiler input {digest}")


def repeat(compiler, sweep):
    from . import units

    def run(mode, body):
        with tempfile.TemporaryFile() as errors:
            trial = subprocess.run([*command, "-std=" + mode, "-"], input=body, env=units.environment(),
                                   stdout=subprocess.DEVNULL, stderr=errors, timeout=60, preexec_fn=units.limits)
            errors.seek(0)
            return trial.returncode, errors.read(65536).splitlines()

    jobs = {tuple(job[:2]): job for job in units.load(units.BASE / "sweep.json")[1]}
    checks = []
    with tempfile.TemporaryDirectory() as folder:
        command, spec = units.configure(compiler, Path(folder) / "includes.json")
        if any(sweep[key] != value for key, value in spec.items()):
            raise ValueError("Unit configuration changed")

        for package, version, path, digest, old, warning, new, diagnostic in sweep["exceptions"]:
            if old == new == 1:
                continue

            body = source(jobs[package, version], digest)
            baseline, messages = run("c++26", body)
            proposed, _ = run("c++2d", body)
            check = {"package": package, "version": version, "path": path, "sha256": digest,
                     "original": [baseline, proposed]}
            checks.append(check)
            if baseline or proposed != 1:
                continue

            sites = [tuple(map(int, msg.split(b":")[1:3])) for msg in messages if msg.startswith(b"<stdin>:")
                     and msg.endswith(b"[-Wdeprecated-missing-comma-variadic-parameter]")]
            lines = body.split(b"\n")
            if not sites or any(n < 1 or n > len(lines) or not lines[n - 1].startswith(b"...", c - 1) for n, c in sites):
                continue

            for n, c in sorted(sites, reverse=True):
                lines[n - 1] = lines[n - 1][:c - 1] + b", " + lines[n - 1][c - 1:]

            check["comma_insertions"] = sites
            check["repaired"] = [run(mode, b"\n".join(lines))[0] for mode in units.MODES]

    counts = sweep["counts"]
    final = {key: counts[key] for key in ("accepted_both", "rejected_both", "lost_acceptance", "gained_acceptance")}
    outcomes = {(0, 0): "accepted_both", (1, 1): "rejected_both", (0, 1): "lost_acceptance", (1, 0): "gained_acceptance"}
    for _, _, _, _, old, _, new, _ in sweep["exceptions"]:
        if (old, new) in outcomes and (old, new) != (1, 1):
            final[outcomes[old, new]] -= 1

    for check in checks:
        outcome = outcomes.get(tuple(check["original"]))
        if outcome:
            final[outcome] += 1

    final["unresolved"] = counts["verified"] - sum(final.values())
    final["baseline_accepted"] = final["accepted_both"] + final["lost_acceptance"]
    final["both_accepted_after_comma"] = sum(c.get("repaired") == [0, 0] for c in checks)
    return {"timeout_seconds": 60, "files": checks, "final": final}
