import collections
import concurrent.futures
import csv
import functools
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from . import audit, census, expanded, impact, study, units
from .fork import binding_type


BASE = study.ROOT / "migration"


def checkpoint(job, wanted):
    return BASE / "clauses" / (units.key([census.revision(), job, wanted]) + ".json")


def capture(job, wanted):
    def sites(body):
        tokens = []
        study.lexer()(body, len(body), study.SITE(lambda *token: tokens.append(token)))
        clauses = []
        for start, offset, end in tokens:
            if offset == end:
                continue

            line = body.count(b"\n", 0, offset) + 1
            column = offset - body.rfind(b"\n", 0, offset)
            clause = body[start:end + 1].decode("latin1")
            prefix = body[max(0, start - 180):start].decode("latin1")
            suffix = body[end + 1:end + 81].decode("latin1")
            clauses.append([offset, line, column, clause, prefix, suffix])

        return clauses

    matched = expanded.recover(job, wanted, sites)
    return {path: matched[digest] for path, digest in wanted.items()}


def sources(selected):
    pending = {}
    files = collections.defaultdict(dict)
    for code, (_, package, version, path, digest, _) in selected.items():
        identity = "\0".join((audit.SEED, package, version, path, digest)).encode("utf-8", "surrogateescape")
        if hashlib.sha256(identity).hexdigest()[:24] != code:
            raise ValueError(f"Mismatched source identity {code}")

        files[package, version][path] = digest

    checkpoints = BASE / "clauses"
    checkpoints.mkdir(exist_ok=True)
    captured = {}
    failures = {}
    with concurrent.futures.ProcessPoolExecutor(5) as pool:
        for job in census.schedule():
            key = job[:2]
            if key not in files:
                continue

            wanted = files.pop(key)
            path = checkpoint(job, wanted)
            if path.exists():
                captured[key] = units.load(path)
                if captured[key].keys() != wanted.keys():
                    raise ValueError(f"Mismatched source paths in {path}")
            else:
                pending[pool.submit(capture, job, wanted)] = key, path

        for future in concurrent.futures.as_completed(pending):
            key, path = pending[future]
            if future.exception():
                failures[key] = str(future.exception())
            else:
                captured[key] = future.result()
                units.save(path, captured[key])

    if files:
        raise ValueError(f"Unknown package versions {list(files)}")

    return captured, failures


def trial(command, mode, source, offset):
    flags = ["-Xclang", "-ast-dump=json", "-Xclang", "-ast-dump-filter", "-Xclang", "P4494Type"]
    try:
        proc = subprocess.run([*command, *flags, "-std=" + mode, "-"], input=source.encode("latin1"),
                              capture_output=True, timeout=units.TIMEOUT, env=units.environment(), preexec_fn=units.limits)
    except subprocess.TimeoutExpired:
        return "timeout", ""

    if proc.returncode not in (0, 1):
        return "compiler_failure", ""

    before = source[:offset]
    location = f"<stdin>:{before.count(chr(10)) + 1}:{len(before.rpartition(chr(10))[2]) + 1}: "
    messages = proc.stderr.decode(errors="replace").splitlines()
    here = [line for line in messages if line.startswith(location)]
    if proc.returncode:
        if any("C++29 requires a comma" in line or "does not contain any unexpanded parameter packs" in line
               for line in here):
            return "rejected", ""

        return next((line for line in messages if "error:" in line), "other_error"), ""

    try:
        spelling = json.loads(proc.stdout)["type"]["desugaredQualType"]
    except (KeyError, json.JSONDecodeError):
        return "missing_type", ""
    if any(line.endswith("[-Wdeprecated-missing-comma-variadic-parameter]") for line in here):
        return "deprecated", spelling

    return ("unexpected_diagnostic" if messages else "accepted"), spelling


@functools.cache
def original(command, program):
    candidates = []
    study.lexer()(program.encode("latin1"), len(program), study.SITE(lambda *token: candidates.append(token)))
    offset = next(dots for _, dots, end in candidates if dots != end)
    return offset, *(trial(command, mode, program, offset) for mode in units.MODES)


@functools.cache
def compare(command, program, insertion=", ", expected="deprecated"):
    offset, (old, reference), (new, proposed) = original(command, program)
    fixed = program[:offset] + insertion + program[offset:]
    if old == expected:
        fixed += f"\nstatic_assert(__is_same(P4494Type, {reference}));"

    old_fixed, old_type = trial(command, "c++26", fixed, offset + len(insertion))
    new_fixed, new_type = trial(command, "c++2d", fixed, offset + len(insertion))
    preserved = (old == expected and new in ("accepted", "rejected") and old_fixed == new_fixed == "accepted"
                 and reference == old_type == new_type)
    return {"original26": old, "original2d": new, "repaired26": old_fixed, "repaired2d": new_fixed,
            "type26": reference, "type2d": proposed, "repaired_type26": old_type, "repaired_type2d": new_type,
            "preserved": preserved}


def pointer(clause, qualifiers):
    if qualifiers is not None:
        return f"struct Owner {{ void probe{clause} {qualifiers}; }};\nusing P4494Type = decltype(&Owner::probe);"

    return f"void probe{clause};\nusing P4494Type = decltype(&probe);"


def generator(command, clause, qualifiers):
    for n in range(26):
        types = ", ".join(f"t##{i}" for i in range(n))
        names = "".join(f"struct T{i}; " for i in range(n))
        program = (f"#define BOOST_PP_COUNTER {n}\n#define BOOST_PP_ENUM_PARAMS(n, t) {types}\n"
                   f"#define BOOST_PP_COMMA_IF(n) {',' if n else ''}\n"
                   f"{names}{pointer(clause, qualifiers)}")
        for edit in (", ", "BOOST_PP_COMMA_IF(BOOST_PP_COUNTER) "):
            checks = compare(command, program, edit, "deprecated" if n else "accepted")
            yield {"arity": n, "program": program, "insertion": edit, **checks}


def source_return(prefix):
    words = prefix.split()
    if len(words) < 2 or not words[-1].replace("::", "").isidentifier():
        return

    if len(words) >= 3 and words[-3] in ("unsigned", "signed", "long", "short", "const", "volatile"):
        return

    if words[-2] in ("void", "int", "bool", "float", "ssize_t"):
        return words[-2]


def fixture(clause, prefix, filename, returns, qualifiers):
    signature = "".join("".join(line.partition("//")[0].split()) for line in clause.splitlines()).removesuffix("noexcept")
    template = "".join(prefix.split()).rpartition("template<")[2].partition(">")[0]
    prelude = ""
    address = "probe"
    category = "parameter_list"
    if filename == "explicit-obj-diagnostics3.C" and signature.startswith("(this"):
        if template == "typename...Selves" or "auto" in clause:
            return None

        return "explicit_object", (f"struct S {{ template<typename Selves> void probe{clause}; }};\n"
                                   "using P4494Type = decltype(&S::probe<S>);")

    if filename == "cxx11-templates.cpp":
        if signature.startswith("([]") or signature in ("(intn,Tt...)", "(Tt...)") and "//" not in clause:
            return None

        if signature in ("(Tt...)", "(T(&)...)"):
            return "lambda_pack", ("template<class...> struct Pack {};\n"
                                   "template<class... A> auto collect(A... args) -> Pack<A...>;\n"
                                   "template<class... T> auto outer() { return collect([]{ "
                                   f"void probe{clause};return &probe; }}()...); }}\n"
                                   "using P4494Type = decltype(outer<int, double>());")

        category = "template_pack"
        prelude = "template<class... T> "
        address += "<int, double>"
    elif filename == "lambda-generic10.C" and signature.startswith(("(args...", "([]")):
        return None
    elif filename == "lambda-const3.C" and signature == "(t2,t...)":
        return None
    elif filename == "fn_mesh.hpp" and signature.startswith(("(dims...", "([]", "(std::forward<Args>")):
        return None
    elif signature == "(F&...)" and template == "classF,class...Ts":
        category = "singular_template"
        prelude = "template<class F, class... Ts> "
        address += "<int>"
    elif signature == "(U(*)(Tconst&),long...)":
        category = "singular_template"
        prelude = "template<class T, class U> "
        address += "<int, double>"
    elif filename == "defarg20.C" and "=I..." in signature:
        category = "default_macro"
        prelude = "#define I {}\n"
    elif signature == "(BOOST_PP_ENUM_PARAMS(N,A)...)":
        category = "boost_proto_positive_arity"
        prelude = "#define BOOST_PP_ENUM_PARAMS(n, t) t##0, t##1\nstruct A0; struct A1; "
    elif signature == "(BOOST_PP_ENUM_PARAMS(BOOST_PP_COUNTER,T)...)":
        return "boost_generator", None
    elif signature.startswith("(T0"):
        prelude = "".join(f"struct T{i}; " for i in range(clause.count(",") + 1))
        return "fixed_type_parameters", prelude + pointer(clause, qualifiers)
    elif signature.startswith(("(T......", "(T...,", "(_ArgTypes......", "(constArgTypes&......", "(ArgTypes......")):
        category = "template_pack"
        name = "_ArgTypes" if "_ArgTypes" in clause else "ArgTypes" if "ArgTypes" in clause else "T"
        prelude = f"template<class... {name}> "
        address += "<int, double>"
    elif signature.startswith("(aeaf::*"):
        category = "member_pointer"
        prelude = "struct C {}; template<class ae, class af> "
        address += "<int, C>"
    elif signature.startswith("(wrap<Arg>"):
        category = "nested_template_pack"
        prelude = "template<class...> struct wrap; template<class Arg, class Next, class... Rest> "
        address += "<int, float, double>"
    elif signature == "(_Func,_BoundArgs&&...)" and template == "typename_Func,typename_BoundArgs":
        category = "singular_template"
        prelude = "struct minus {}; template<typename _Func, typename _BoundArgs> "
        address += "<minus, int&>"
    elif signature.startswith(("(TsTVars", "(Args&&", "(T&...")) and template in ("classT", "typenameTs", "typenameArgs"):
        category = "singular_template"
        name = template.removeprefix("class").removeprefix("typename")
        prelude = f"template<class {name}> "
        address += "<int>"
    elif signature.startswith(("(auto......", "(autox...")):
        category = "abbreviated_template"
        address += "<int, double>" if "......" in signature else "<int>"
    elif filename == "sizeof.cpp" and (signature.startswith("(reinterpret_cast<wrap<") or
                                       signature in ("(i,static_cast<IS*>(this)...)", "(v,is...)")):
        return None
    elif filename.startswith("variadic-comma") and signature in ("(auto...)", "(T...)"):
        return None
    elif filename == "vt-65790.C" and signature == "(Seq...)" and prefix.rstrip().endswith("g"):
        return None
    elif filename == "Logging.cxx" and signature == "(std::forward<Ts>(args)...)":
        return None
    elif filename == "pr83720_0.C" and signature in ("(ao...)", "(constint&,ao...)", "(as...)"):
        return None
    elif filename in ("type_traits", "refwrap.h") and signature in (
        "(_ArgTypes...)", "(get(),std::forward<_Args>(__args)...)"
    ):
        return None
    else:
        if "debug::level_e" in clause:
            category = "opaque_type"
            prelude = "struct debug { struct level_e; }; "

        for name in ("Job", "DestInfo", "Modem", "fxStr", "LogLevel", "RS_DebugLevel", "Token", "EGLint",
                     "L_LEVEL", "LSPString", "libcall_fn", "Type"):
            if name in clause:
                category = "opaque_type"
                prelude += f"struct {name}; "

        for name, header in (("size_t", "stddef.h"), ("std::string", "string"), ("u_int", "sys/types.h")):
            if name in clause:
                prelude = f"#include <{header}>\n" + prelude

    if returns == "ssize_t":
        prelude = "#include <sys/types.h>\n" + prelude

    return category, f"{prelude}{returns or 'void'} probe{clause};\nusing P4494Type = decltype(&{address});"


def save(name, rows):
    path = BASE / (name + ".csv")
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for row in rows for k in row)), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    return study.digest(path)


def run(compiler):
    selected = impact.observed(*impact.inputs()[2:])
    BASE.mkdir(exist_ok=True)
    files = []
    sites = []
    models = []
    fingerprints = {}
    packages = collections.defaultdict(collections.Counter)
    scopes = collections.defaultdict(collections.Counter)
    with tempfile.TemporaryDirectory() as folder:
        command, spec = units.configure(compiler, Path(folder) / "includes.json")
        captured, failures = sources(selected)
        for code, (scope, package, version, path, digest, origin) in sorted(selected.items()):
            file = {"id": code, "scope": scope, "package": package, "version": version, "path": path,
                    "sha256": digest, "origin": origin}
            attempts = []
            clauses = captured.get((package, version), {}).get(path, [])
            if (package, version) in captured:
                fingerprint = units.key(clauses)
                if fingerprints.setdefault(digest, fingerprint) != fingerprint:
                    raise ValueError(f"Inconsistent clauses for {digest}")

            for offset, line, column, clause, prefix, suffix in clauses:
                returns = source_return(prefix)
                filename = Path(path).name
                qualifiers = suffix.partition(">")[0].strip() if filename == "is_mem_fun_pointer_impl.hpp" else None
                typed = clause + " noexcept" if qualifiers is None and suffix.lstrip().startswith("noexcept>") else clause
                example = fixture(typed, prefix, filename, returns, qualifiers)
                if example is None:
                    continue

                kind, program = example
                if kind == "boost_generator":
                    trials = list(generator(tuple(command), typed, qualifiers))
                    models.extend({"id": code, "offset": offset, **t} for t in trials)
                    plain, conditional = trials[::2], trials[1::2]
                    checks = {**conditional[1], "preserved": all(t["preserved"] for t in conditional),
                              "plain_comma": all(t["preserved"] for t in plain)}
                else:
                    checks = compare(tuple(command), program)
                    checks = {**checks, "insertion": ", ", "plain_comma": checks["preserved"]}
                attempts.append(checks)
                sites.append({**file, "offset": offset, "line": line, "column": column, "clause": clause,
                              "source_return": returns, "fixture": kind, "program": program, **checks})

            verified = bool(attempts) and all(t["preserved"] for t in attempts)
            counts = {"sites": len(attempts), "preserved_sites": sum(t["preserved"] for t in attempts),
                      "plain_comma_preserved_sites": sum(t["plain_comma"] for t in attempts),
                      "excluded": len(clauses) - len(attempts)}
            files.append({**file, **counts, "verified": verified, "source_error": failures.get((package, version))})
            for group in (packages[package], scopes[scope]):
                group.update(counts)
                group.update(files=1, verified_files=int(verified))

    binding = {mode: {"original": binding_type(command[0], mode, False),
                      "repaired": binding_type(command[0], mode, True)} for mode in units.MODES}
    if study.digest(Path(command[0])) != spec["compiler_sha256"]:
        raise RuntimeError("Compiler changed during migration")

    aggregates = [{"package": package, **counts} for package, counts in sorted(packages.items())]
    artifacts = {name + ".csv": save(name, rows) for name, rows in
                 (("declarations", sites), ("files", files), ("packages", aggregates), ("macro", models))}
    verified = sum(f["verified"] for f in files)
    summary = {
        "endpoint": "isolated_parameter_list", "compiler_sha256": spec["compiler_sha256"],
        "target": spec["target"], "script_sha256": study.digest(Path(__file__)), "inputs_sha256": units.key(selected),
        "overlay_sha256": spec["overlay_sha256"], "synthetic_binding_pack": binding,
        "clauses_sha256": units.key(fingerprints),
        "files": len(files), "distinct_contents": len({f["sha256"] for f in files}),
        "packages": len(packages), "versions": len(captured) + len(failures),
        "verified_files": verified, "unresolved_files": len(files) - verified,
        "source_failures": len(failures), "unresolved_sites": sum(not s["preserved"] for s in sites),
        "verified_packages": sum(p["files"] == p["verified_files"] for p in aggregates),
        "sites": len(sites), "preserved_sites": sum(s["preserved"] for s in sites),
        "source_returns": collections.Counter(s["source_return"] or "void_surrogate" for s in sites),
        "plain_comma_preserved_sites": sum(s["plain_comma"] for s in sites),
        "generator_arity_checks": len(models) // 2,
        "generator_plain_passed": sum(m["preserved"] for m in models[::2]),
        "generator_conditional_passed": sum(m["preserved"] for m in models[1::2]),
        "distinct_parameter_lists": len({s["clause"] for s in sites}),
        "original26_deprecated": sum(s["original26"] == "deprecated" for s in sites),
        "original2d_rejected": sum(s["original26"] == "deprecated" and s["original2d"] == "rejected" for s in sites),
        "original2d_changed": sum(s["original2d"] == "accepted" and s["original26"] == "deprecated"
                                  and s["type26"] != s["type2d"] for s in sites),
        "by_scope": scopes,
        "by_fixture": collections.Counter(s["fixture"] for s in sites), "artifacts": artifacts,
    }
    (BASE / "summary.json").write_text(json.dumps(summary, sort_keys=True) + "\n")
    return summary
