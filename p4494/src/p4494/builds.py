import concurrent.futures
import gzip
import json
import os
import platform
import shlex
import shutil
import tarfile
import tempfile
from pathlib import Path

from . import audit, census, deps, design, isolate, postimage, study, units
from .fetch import get_archive


def unpack(job, root, sandbox):
    source = root / "src"
    source.mkdir()
    changes = []
    size = 0
    for name, checksum, length in sorted(job[2], key=lambda f: (".debian.tar." in f[0], ".orig-" in f[0])):
        with get_archive(name, checksum, length) as stream:
            if name.endswith(".diff.gz"):
                with gzip.GzipFile(fileobj=stream, mode="rb") as diff:
                    changes = [(name, diff.read(), 1)]

                continue

            packaging = ".debian.tar." in name
            if packaging:
                changes = list(postimage.series(stream, next((f for f in job[2] if ".orig.tar." in f[0]), None)))
                stream.seek(0)
                if (source / "debian").is_dir():
                    (source / "debian").rename(root / "upstream-debian")

            target = source
            if ".orig-" in name:
                target = source / name.rpartition(".orig-")[2].split(".tar.")[0]

            with tarfile.open(fileobj=stream) as tree:
                size += sum(m.size for m in tree)
                if size > 800_000_000:
                    raise ValueError("unpacked_size_limit")

                if (root / "SRC").exists():
                    names = {m.name for m in tree if not m.isdir()}
                    if len(names) != len({name.casefold() for name in names}):
                        raise ValueError("case_collisions")

                roots = {Path(m.name).parts[0] for m in tree if Path(m.name).parts}
                if "/" in roots or ".." in roots:
                    raise ValueError("invalid_archive_root")

                nested = not packaging and len(roots) == 1 and any(len(Path(m.name).parts) > 1 for m in tree)
                with tempfile.TemporaryDirectory(dir=root) as staging:
                    tree.extractall(staging, filter="data")
                    original = Path(staging) / next(iter(roots)) if nested else Path(staging)
                    if not original.resolve().is_relative_to(staging) or not target.resolve().is_relative_to(source):
                        raise ValueError("invalid_source_root")

                    for item in original.iterdir():
                        dest = target / item.name
                        if not dest.resolve().is_relative_to(source.resolve()):
                            raise ValueError("invalid_archive_path")

                    target.mkdir(parents=True, exist_ok=True)
                    if any((target / item.name).exists() or (target / item.name).is_symlink() for item in original.iterdir()):
                        raise ValueError("overlapping_archives")

                    for item in original.iterdir():
                        item.rename(target / item.name)

    for name, body, strip in changes:
        if not body:
            raise ValueError("missing_patch")

        status, _ = isolate.execute(sandbox, source, ["patch", "-f", f"-p{strip}"], design.LIMITS["patch"], body)
        if status:
            raise ValueError("patch_failed " + name)

    return source


def commands(source):
    if (source / "CMakeLists.txt").is_file():
        return "cmake", [["cmake", "-S", ".", "-B", "../build", "-G", "Ninja", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
                           "-DFETCHCONTENT_FULLY_DISCONNECTED=ON"]], ["cmake", "--build", "../build", "-j2"], [
            "ctest", "--test-dir", "../build", "--timeout", "15"]

    if (source / "meson.build").is_file():
        return "meson", [["meson", "setup", "../build", "--wrap-mode=nodownload"]], [
            "meson", "compile", "-C", "../build", "-j", "2"], ["meson", "test", "-C", "../build", "--no-rebuild"]

    configure = []
    if (source / "configure").is_file():
        configure.append(["sh", "./configure"])
    elif (source / "configure.ac").is_file() or (source / "configure.in").is_file():
        configure.extend([["autoreconf", "-fi"], ["sh", "./configure"]])
    elif not any((source / name).is_file() for name in ("GNUmakefile", "Makefile", "makefile")):
        raise ValueError("no_supported_root_build")

    return "autotools" if configure else "make", configure, ["make", "-j2"], ["make", "check"]


def failure(log):
    lines = [line.strip() for line in log.splitlines() if line.strip()]
    errors = [line for line in lines if any(x in line.lower() for x in ("error:", "not found", "no such file", "could not find"))]
    if not errors:
        errors = [line for line in lines if any(x in line.lower() for x in ("error", "failed"))]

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
                                    "config-temp/", "conftest.")):
            continue

        different += unit["mode"] != mode
        if unit["errors"]:
            continue

        units_seen.add(name)
        for decl in unit["decls"]:
            declarations[units.key(decl)] = decl

    return {"units": sorted(units_seen), "mismatched_modes": different,
            "declarations": [declarations[key] for key in sorted(declarations)]}


def trial(template, root, compiler, plugin, mode, edits):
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
    flags = ["-std=" + mode, "-fplugin=" + str(plugin), "-fno-color-diagnostics", "-fno-crash-diagnostics",
             "-Wdeprecated-missing-comma-variadic-parameter", "-Wno-error=deprecated-missing-comma-variadic-parameter"]
    wrapper.write_text(f"#!{shutil.which('sh')}\nexec {shlex.quote(compiler)} \"$@\" {shlex.join(flags)}\n")
    wrapper.chmod(0o700)
    drivers = root / "drivers"
    drivers.mkdir()
    for name in ("g++", "c++", "clang++"):
        (drivers / name).symlink_to(wrapper)

    sandbox[1]["PATH"] = str(drivers) + os.pathsep + sandbox[1]["PATH"]
    (root / "obs").mkdir()
    system, configure, build, tests = commands(source)
    run = {"system": system}
    for phase, command in [*(("configure", cmd) for cmd in configure), ("build", build), ("test", tests)]:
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
            run["diagnostic"] = any(message in log for message in ("C++29 requires a comma", "does not contain any unexpanded parameter packs"))

        run[phase] = status
        if status:
            run["failure"] = failure(log)
            break

    return run


def passes(run):
    return run.get("build") == 0 and bool(run.get("units")) and not run["mismatched_modes"]


def eligible(job):
    return sum(f[2] for f in job[2]) <= design.MAX_BYTES


def compare(job, compiler, plugin):
    if not eligible(job):
        return {"skip": "source_size_limit"}

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        template = unpack(job, root, isolate.setup(root, compiler, plugin))
        commands(template)

        def attempt(mode, edits=()):
            try:
                with tempfile.TemporaryDirectory() as folder:
                    return trial(template, Path(folder).resolve(), compiler, plugin, mode, edits)
            except (OSError, ValueError, KeyError) as exc:
                return {"failure": str(exc)[:220]}

        before = attempt(design.MODES[0])
        after = attempt(design.MODES[1])
        pair = {"baseline": before, "proposed": after}
        if not passes(before):
            return pair

        sites = {(d["spelling_file"], d["spelling_line"], d["spelling_column"]) for d in before["declarations"]
                 if d["form"] == "omitted" and not d["macro"] and d["spelling_file"].startswith("src/")}
        if sites:
            pair["edits"] = sorted(sites)
            pair["repaired"] = [attempt(mode, sites) for mode in design.MODES]

        return pair


def run_one(job, compiler, plugin):
    try:
        return compare(job, compiler, plugin)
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
            "dependency_resolver": study.digest(Path(deps.__file__)),
            "dependency_source": study.SNAPSHOT if automatic else "host",
            "platform": "-".join(system), "plan": study.digest(design.ROOT / "plan.json")}
    base = design.ROOT / units.key(spec)
    base.mkdir(exist_ok=True)
    assigned = units.assigned(manifest["rows"], shard)
    selected = [jobs[p, v] for p, v, _ in assigned if eligible(jobs[p, v])]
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

                if bool(recorded and recorded.get("installed_sha256")) != (automatic and eligible(job)):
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

    return {"directory": base.name, "pairs_sha256": digest, "records": len(records), **spec}
