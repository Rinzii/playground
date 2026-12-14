import concurrent.futures
import json
import os
import platform
import shlex
import shutil
import tarfile
import tempfile
from pathlib import Path

from . import audit, census, deps, design, isolate, study, units, unpack


def recipes(source):
    if all((source / name).is_file() for name in ("DESCRIPTION", "NAMESPACE")) and (source / "src").is_dir():
        yield "r"
    elif (source / "CMakeLists.txt").is_file():
        yield "cmake"
    elif (source / "meson.build").is_file():
        yield "meson"
    elif any((source / name).is_file() for name in ("configure", "configure.ac", "configure.in")):
        yield "autotools"
    elif len(list(source.glob("*.pro"))) == 1:
        yield "qmake"
    elif (source / "pyproject.toml").is_file():
        yield "wheel"
    elif (source / "setup.py").is_file():
        yield "setuptools"
    elif any((source / name).is_file() for name in ("GNUmakefile", "Makefile", "makefile")):
        yield "make"

    if os.environ.get("P4494_SYSROOT") and (source / "debian/rules").is_file():
        yield "debian"


def commands(source, system, env):
    if system in ("cmake", "cmake-tests"):
        testing = ["-DBUILD_TESTING=ON", "-DBUILD_TESTS=ON"] if system == "cmake-tests" else []
        return [["cmake", "-S", ".", "-B", "../build", "-G", "Ninja", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
                 "-DCMAKE_INTERPROCEDURAL_OPTIMIZATION=OFF", "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", *testing]], [
            "cmake", "--build", "../build", "-j2"], ["ctest", "--test-dir", "../build", "--timeout", "15"]

    if system == "meson":
        return [["meson", "setup", "../build", "--wrap-mode=nodownload"]], [
            "meson", "compile", "-C", "../build", "-j", "2"], ["meson", "test", "-C", "../build", "--no-rebuild"]

    if system == "r":
        library = source.parent / "rlib"
        library.mkdir()
        flags = source.parent / "Makevars"
        flags.write_text("".join(f"CXX{version} = {env['CXX']}\n" for version in ("", 11, 14, 17, 20, 23, 26)))
        env["R_MAKEVARS_USER"] = str(flags)

        return [], ["R", "CMD", "INSTALL", "--preclean", "--no-docs", "--no-byte-compile", "-l", str(library), "."], None

    if system == "qmake":
        project = next(source.glob("*.pro"))
        env["QT_SELECT"] = "5"
        qmake = "qmake"
        if os.environ.get("P4494_SYSROOT") and (source / "debian/control").is_file():
            control = (source / "debian/control").read_bytes().lower()
            if b"qt6-" in control or b"qt6base" in control:
                qmake = "qmake6"

        return [[qmake, project.name, "QMAKE_CC=" + env["CC"], "QMAKE_CXX=" + env["CXX"]]], [
            "make", "-j2", "CXX=" + env["CXX"]], None

    if system == "wheel":
        return [], ["python3", "-m", "build", "--no-isolation", "--wheel", "--outdir", "../wheel", "."], None

    if system == "setuptools":
        return [], ["python3", "setup.py", "build_ext", "--force", "--inplace"], None

    if system == "debian":
        env["DEB_BUILD_OPTIONS"] = "parallel=2 nocheck nodoc"
        env["DEB_BUILD_MAINT_OPTIONS"] = "optimize=-lto"
        rules = ["./debian/rules"] if os.access(source / "debian/rules", os.X_OK) else ["make", "-f", "debian/rules"]

        return [], [*rules, "build"], None

    configure = []
    if system == "autotools":
        script = source / "configure"
        if not script.is_file():
            configure.append(["autoreconf", "-fi"])

        configure.append(["./configure"] if not script.is_file() or os.access(script, os.X_OK) else ["sh", "./configure"])

    return configure, ["make", "-j2"], ["make", "check"]


def failure(log):
    lines = [line.strip() for line in log.splitlines() if line.strip()]
    errors = [line for line in lines if any(x in line.lower() for x in ("error:", "cmake error", "fatal:", "undefined reference"))]
    if not errors:
        errors = [line for line in lines if any(x in line.lower() for x in ("***", "failed", "no such file", "could not find", "not found"))][-1:]

    return (errors or lines or [""])[0][:280]


def observations(folder, mode):
    units_seen = set()
    declarations = {}
    different = 0
    if folder.is_symlink():
        raise ValueError("invalid_observation_folder")

    for path in folder.glob("tu-*.json"):
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 16 << 20:
            raise ValueError("invalid_observation")

        unit = json.loads(path.read_bytes())
        name = unit["tu"]
        if not name.startswith(("src/", "build/")) or not census.scope(name):
            continue

        if any(p in name for p in ("CMakeFiles/CMake", "CMakeScratch/", "CompilerIdCXX/", "meson-private/",
                                    "config-temp/", "conftest.", "TryCompile-", "/_configtest.", "/CMakeTmp/",
                                    "/config.tests/", "/CMakeChecks/", "/CMakeTest", "/build/temp.")):
            continue

        different += unit["mode"] != mode
        if unit["errors"]:
            continue

        units_seen.add(name)
        for decl in unit["decls"]:
            declarations[units.key(decl)] = decl

    return {"units": sorted(units_seen), "mismatched_modes": different,
            "declarations": [declarations[key] for key in sorted(declarations)]}


def trial(template, root, compiler, plugin, system, mode, edits):
    source = root / "src"
    shutil.copytree(template, source, symlinks=True)
    for path, line, column in sorted(edits, reverse=True):
        target = root / path
        if not target.resolve().is_relative_to(source) or target.is_symlink():
            raise ValueError("non_source_repair")

        lines = target.read_bytes().split(b"\n")
        if not (0 < line <= len(lines) and column > 0 and lines[line - 1].startswith(b"...", column - 1)):
            raise ValueError("non_literal_repair")

        lines[line - 1] = lines[line - 1][:column - 1] + b", " + lines[line - 1][column - 1:]
        target.write_bytes(b"\n".join(lines))

    sandbox = isolate.setup(root, compiler, plugin)
    wrapper = root / "cxx"
    flags = [*design.CXX_FLAGS, "-std=" + mode, "-fplugin=" + str(plugin), "-fno-color-diagnostics", "-fno-crash-diagnostics",
             "-Wdeprecated-missing-comma-variadic-parameter", "-Wno-error=deprecated-missing-comma-variadic-parameter"]
    wrapper.write_text(f"#!{shutil.which('sh')}\nexec {shlex.quote(compiler)} \"$@\" {shlex.join(flags)}\n")
    wrapper.chmod(0o700)
    drivers = root / "drivers"
    drivers.mkdir()
    aliases = {"g++", "c++", "clang++"}
    if sysroot := os.environ.get("P4494_SYSROOT"):
        aliases.update(p.name for p in (Path(sysroot) / "usr/bin").glob("*g++*") if p.is_file())

    for name in aliases:
        (drivers / name).symlink_to(wrapper)

    sandbox[1]["PATH"] = str(drivers) + os.pathsep + sandbox[1]["PATH"]
    (root / "obs").mkdir()
    configure, build, tests = commands(source, system, sandbox[1])
    run = {"system": system}
    for phase, command in [*(("configure", cmd) for cmd in configure), ("build", build), ("test", tests)]:
        if command is None:
            run[phase] = "none"
            continue

        if phase == "build":
            (root / "build-obs").mkdir()
            sandbox[1]["P4494_OBSERVE"] = str(root / "build-obs")

        status, log = isolate.execute(sandbox, source, command, design.LIMITS[phase])
        if phase == "test":
            missing = any(message in log for message in ("No tests were found", "No tests defined", "No rule to make target 'check'",
                                                          "No rule to make target `check'", "Nothing to be done for `check'"))
            run["test"] = "none" if missing else status
            run["test_evidence"] = [line.strip()[:160] for line in log.splitlines()
                                    if "tests passed" in line or "Total:" in line or "Ok:" in line or "PASS:" in line][-3:]
            if status and not missing:
                run["test_error"] = failure(log)

            continue

        if phase == "build":
            run.update(observations(root / "build-obs", mode))
            if not configure:
                run["source_units"] = sum(name.startswith("src/") and ".." not in Path(name).parts
                                          and (template / name[4:]).is_file() for name in run["units"])

            run["diagnostic"] = any(message in log for message in ("C++29 requires a comma", "does not contain any unexpanded parameter packs"))

        run[phase] = status
        if status:
            run["failure"] = failure(log)
            break

    return run


def passes(run):
    return (run.get("build") == 0 and bool(run.get("units")) and not run["mismatched_modes"]
            and run.get("source_units") != 0)


def eligible(job, limit=design.MAX_BYTES):
    return sum(f[2] for f in job[2]) <= limit


def compare(job, compiler, plugin, system=None):
    if not eligible(job):
        return {"skip": "source_size_limit"}

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        template = unpack.unpack(job, root, isolate.setup(root, compiler, plugin))
        fixed = system is not None
        choices = [system] if fixed else list(recipes(template))
        if not choices:
            return {"skip": "no_supported_root_build"}

        def attempt(mode, edits=()):
            try:
                with tempfile.TemporaryDirectory() as folder:
                    return trial(template, Path(folder).resolve(), compiler, plugin, system, mode, edits)
            except (OSError, ValueError, KeyError) as exc:
                return {"system": system, "failure": str(exc)[:220]}

        attempts = []
        while choices:
            system = choices.pop(0)
            before = attempt(design.MODES[0])
            if fixed or passes(before) or "timeout" in (before.get("configure"), before.get("build")):
                break

            if system == "cmake" and before.get("build") == 0 and not before["units"]:
                choices.insert(0, "cmake-tests")

            if choices:
                prior = {k: v for k, v in before.items() if k not in ("units", "declarations")}
                attempts.append({**prior, "unit_count": len(before.get("units", []))})

        after = attempt(design.MODES[1])
        pair = {"baseline": before, "proposed": after, "earlier_baselines": attempts}
        if not passes(before):
            return pair

        sites = {(d["spelling_file"], d["spelling_line"], d["spelling_column"]) for d in before["declarations"]
                 if d["form"] == "omitted" and not d["macro"] and d["spelling_file"].startswith("src/")}
        if sites:
            pair["edits"] = sorted(sites)
            pair["repaired"] = [attempt(mode, sites) for mode in design.MODES]

        return pair


def run_one(job, compiler, plugin, system=None):
    try:
        return compare(job, compiler, plugin, system)
    except (OSError, ValueError, tarfile.TarError, EOFError) as exc:
        return {"skip": str(exc)[:220]}


def run(compiler, plugin, *, shard=None, require_complete=False):
    compiler = shutil.which(compiler)
    if not compiler:
        raise FileNotFoundError("Set P4494_CLANG to the built fork")

    manifest = design.select()
    jobs = {tuple(job[:2]): job for job in census.schedule()}
    system = [platform.system(), platform.machine()]
    if platform.system() == "Linux":
        release = platform.freedesktop_os_release()
        system.extend([release["ID"], release.get("VERSION_ID", "")])

    automatic = bool(os.environ.get("P4494_SYSROOT"))
    spec = {"compiler": study.digest(Path(compiler)), "observer": study.digest(plugin),
            "driver": study.digest(Path(__file__)), "isolation": study.digest(Path(isolate.__file__)),
            "preparation": study.digest(Path(unpack.__file__)),
            "timeouts_seconds": design.LIMITS, "source_bytes_limit": design.MAX_BYTES, "cxx_flags": design.CXX_FLAGS,
            "recipe_selection": "first verified C++26 build, stop on timeout, same recipe for both modes and rechecks",
            "dependency_resolver": study.digest(Path(deps.__file__)),
            "dependency_source": study.SNAPSHOT if automatic else "host",
            "platform": "-".join(system), "plan": study.digest(design.ROOT / "plan.json")}
    previous = None
    if require_complete and (origin := os.environ.get("P4494_REANALYZE")):
        previous = json.loads(Path(origin).read_bytes())["project_builds"]["experiment"]
        recorded = {k: v for k, v in previous.items() if k not in ("directory", "pairs_sha256", "records")}
        if units.key(recorded) != previous["directory"] or any(
                recorded[k] != spec[k] for k in ("compiler", "observer", "plan", "platform", "dependency_source")):
            raise ValueError("Incompatible original build environment")

        spec = recorded

    limit = spec.get("source_bytes_limit", manifest["source_bytes_limit"])
    base = design.ROOT / units.key(spec)
    base.mkdir(exist_ok=True)
    assigned = deps.assigned(manifest["rows"], shard)
    selected = [jobs[p, v] for p, v, _ in assigned if eligible(jobs[p, v], limit)]
    checks = {} if require_complete else deps.resolve(selected)
    if automatic and not require_complete and checks.keys() != {job[:2] for job in selected}:
        raise ValueError("Incomplete dependency checks")

    pending = {}
    records = []
    fresh = 0
    with concurrent.futures.ProcessPoolExecutor(2) as pool:
        for package, version, arm in assigned:
            job = jobs[package, version]
            path = base / (units.key(job) + ".json")
            check = checks.get((package, version))
            if path.exists() or require_complete:
                entry = units.load(path)
                if (entry["package"], entry["version"], entry["arm"]) != (package, version, arm):
                    raise ValueError(f"Mismatched build checkpoint {path}")

                recorded = entry["dependencies"]
                if not require_complete and recorded != check:
                    raise ValueError(f"Changed build dependencies for {path}")

                if bool(recorded and recorded.get("installed_sha256")) != (automatic and eligible(job, limit)):
                    raise ValueError(f"Mismatched dependency checkpoint {path}")

                if recorded:
                    digest = recorded["installed_sha256"]
                    if study.digest(deps.INVENTORY / (digest + ".json")) != digest:
                        raise ValueError(f"Changed package inventory for {path}")

                if bool(recorded and recorded["unmet"]) != (entry.get("skip") == "dependencies_unresolved"):
                    raise ValueError(f"Mismatched dependency status {path}")
            else:
                fresh += 1
                entry = {"package": package, "version": version, "arm": arm,
                         "platform": platform.platform(), "dependencies": check}
                if not (automatic and check and check["unmet"]):
                    pending[pool.submit(run_one, job, compiler, plugin)] = path, entry
                    continue

                entry["skip"] = "dependencies_unresolved"
                units.save(path, entry)

            records.append(entry)

        print(base, len(pending), "pending", flush=True)
        for index, future in enumerate(concurrent.futures.as_completed(pending), 1):
            path, entry = pending[future]
            entry.update(future.result())
            units.save(path, entry)
            records.append(entry)
            if index % 10 == 0:
                print(index, len(pending), sum(passes(r.get("baseline", {})) for r in records), "baseline", flush=True)

    if study.digest(Path(compiler)) != spec["compiler"] or study.digest(plugin) != spec["observer"]:
        raise ValueError("Changed build tools")

    if shard is not None:
        from . import effects

        rechecks = effects.repeat(base, records, compiler, plugin, spec=spec, require_complete=require_complete)

        return {"directory": base.name, "shard": list(shard), "records": len(records), "fresh": fresh, "rechecks": len(rechecks)}

    audit.save(base / "environment.json", json.dumps(spec, sort_keys=True).encode())
    ordered = sorted(records, key=lambda r: (r["package"], r["version"]))
    digest = audit.save(base / "pairs.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in ordered).encode())
    if previous and (previous["pairs_sha256"] != digest or previous["records"] != len(ordered)):
        raise ValueError("Changed original build measurements")

    return {"directory": base.name, "pairs_sha256": digest, "records": len(records), **spec}
