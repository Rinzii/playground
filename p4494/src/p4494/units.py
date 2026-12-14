import collections
import concurrent.futures
import gzip
import hashlib
import json
import os
import platform
import resource
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from . import census, study
from .fetch import get_archive
from .fork import REVISION
from .measure import spellings


BASE = census.BASE / "units"
LIMIT = 1_000_000
TIMEOUT = 5
MODES = ("c++26", "c++2d")
LIBSTDCXX = ("pool/main/g/gcc-16/libstdc++-16-dev_16.2.0-8_amd64.deb",
             "3132be6d65f6620926eff8a1e0b2e0b4c1d8e824880c4a5bd97f09d501001fef", 4731820)


def schedule():
    names = set()
    suffixes = tuple(s.encode() for s in census.CXX)
    for component, (_, sha) in census.INDEXES.items():
        with gzip.open(census.index(component, "Contents-source.gz", sha)) as stream:
            for row in stream:
                path, _, packages = row.rpartition(b"\t")
                if path.endswith(suffixes):
                    names.update(component + "/" + p for p in packages.strip().decode().split(","))

    return [job for job in census.schedule() if job[0] in names and sum(f[2] for f in job[2]) <= LIMIT]


def environment():
    return {key: os.environ[key] for key in ("SDKROOT",) if key in os.environ}


def configure(compiler, overlay):
    if not compiler:
        raise ValueError("Set P4494_CLANG to the P4494R0 clang++ executable.")

    compiler = shutil.which(compiler)
    if not compiler:
        raise FileNotFoundError("Set P4494_CLANG to the P4494R0 clang++ executable.")

    command = [compiler, "--no-default-config", "-x", "c++"]
    discovery = subprocess.run([*command, "-v", "-E", "-"], input=b"", capture_output=True,
                               env=environment(), check=True)
    log = discovery.stderr.decode()
    if REVISION not in log.splitlines()[0]:
        raise ValueError("Unexpected Clang revision")

    paths = log.split("#include <...> search starts here:")[1].split("End of search list.")[0]
    command.append("-nostdinc")
    roots = []
    target = log.splitlines()[1]
    sid = target.startswith("Target: x86_64-") and "linux-gnu" in target
    if sid:
        from . import headers

        folder = overlay.with_suffix(".libstdcxx")
        with get_archive(*LIBSTDCXX) as archive:
            headers.unpack(archive, folder, 128 << 20)

        prefix = "/__libstdcxx__/"
        roots.append({"type": "directory-remap", "name": prefix, "external-contents": str(folder),
                      "use-external-name": False})
        for subdir in ("c++/16", "x86_64-linux-gnu/c++/16", "c++/16/backward"):
            command.extend(["-isystem", prefix + subdir])

    for line in paths.splitlines():
        name = line.strip()
        if not Path(name).is_absolute() or name.endswith((" (framework directory)", "/local/include")):
            continue

        if sid and "c++" in Path(name).parts:
            continue

        name = str(Path(name).resolve(strict=True))
        roots.append({"type": "directory-remap", "name": name, "external-contents": name})
        command.extend(["-isystem", name])

    spec = {"version": 0, "redirecting-with": "redirect-only", "roots": roots}
    overlay.write_text(json.dumps(spec))
    if sid:
        roots[0]["external-contents"] = LIBSTDCXX[1]

    command.extend(["-fsyntax-only", "-fno-modules", "-fno-crash-diagnostics", "-fno-caret-diagnostics",
                    "-ferror-limit=10", "-Wno-everything", "-Wdeprecated-missing-comma-variadic-parameter",
                    "-ivfsoverlay", str(overlay)])
    canary = ("#include <algorithm>\n#include <cstddef>\n#include <utility>\n#include <vector>\n"
              "static_assert(std::min(std::size_t{1}, std::size_t{2}) == 1);\n"
              f'#if __has_include("{overlay}")\n#error outside overlay\n#endif\n')
    for mode in MODES:
        subprocess.run([*command, "-std=" + mode, "-"], input=canary.encode(),
                       env=environment(), check=True, timeout=30)

        if compile_unit(command, mode, b"void f(int...);") != (int(mode == "c++2d"), True):
            raise ValueError("Missing P4494 diagnostic")

    return command, {"compiler_sha256": study.digest(Path(compiler)), "target": target,
                     "standard_library": LIBSTDCXX if sid else "host",
                     "overlay_sha256": key(spec), "scanner_sha256": study.digest(Path(__file__)),
                     "census_revision": census.revision(), "max_archive_bytes": LIMIT, "timeout_seconds": TIMEOUT}


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (65536, 65536))


def compile_unit(command, mode, body):
    with tempfile.TemporaryFile() as errors:
        try:
            proc = subprocess.run([*command, "-std=" + mode, "-"], input=body, env=environment(),
                                  stdout=subprocess.DEVNULL, stderr=errors, timeout=TIMEOUT, preexec_fn=limits)
        except subprocess.TimeoutExpired:
            return "timeout", False

        errors.seek(0)
        log = errors.read(65536)

    if mode == "c++26":
        diagnostic = any(b": warning: " in line and line.endswith(b"[-Wdeprecated-missing-comma-variadic-parameter]")
                         for line in log.splitlines())
    else:
        diagnostic = any(b": error: C++29 requires a comma" in line or
                         b": error: " in line and b"does not contain any unexpanded parameter packs" in line
                         for line in log.splitlines())

    return proc.returncode, diagnostic


def inspect(job, command):
    package, version, files = job
    unique = {}
    for name, sha, size in files:
        if ".tar." not in name:
            continue

        component = name.rpartition(".orig-")[2].split(".tar.")[0] + "/" if ".orig-" in name else ""
        with get_archive(name, sha, size) as stream, tarfile.open(fileobj=stream, stream=True) as tree:
            for path, body in census.members(tree, package, component, set()):
                if not path.endswith(census.CXX) or not body or b"\0" in body[:8192] or not next(spellings(body), None):
                    continue

                digest = hashlib.sha256(body).hexdigest()
                if digest not in unique:
                    unique[digest] = {"paths": [], "modes": [compile_unit(command, mode, body) for mode in MODES]}

                unique[digest]["paths"].append([path, component + path.removeprefix(component).partition("/")[2]])

    return {"package": package, "version": version, "files": unique}


def key(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def save(path, value):
    part = path.with_suffix(".part")
    part.write_text(json.dumps([key(value), value], sort_keys=True))
    part.replace(path)


def load(path):
    checksum, value = json.loads(path.read_bytes())
    if key(value) != checksum:
        raise ValueError(f"Invalid unit checkpoint {path}")

    return value


def assigned(jobs, shard):
    if shard is None:
        return jobs

    index, total = shard
    if type(index) is not int or type(total) is not int or not 0 <= index < total:
        raise ValueError("Expected a zero-based shard index and positive shard count")

    return jobs[index::total]


def run(compiler, *, shard=None, require_complete=False):
    BASE.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as folder, concurrent.futures.ProcessPoolExecutor(4) as pool:
        command, spec = configure(compiler, Path(folder) / "includes.json")
        directory = BASE / key(spec)
        directory.mkdir(exist_ok=True)
        jobs = assigned(schedule(), shard)
        pending = {}
        for job in jobs:
            path = directory / (key(job) + ".json")
            if not path.exists() and not (require_complete and shard is None):
                pending[pool.submit(inspect, job, command)] = path, job[:2]
                continue

            entry = load(path)
            if (entry["package"], entry["version"]) != tuple(job[:2]):
                raise ValueError(f"Mismatched unit checkpoint {path}")

        failures = []
        for index, future in enumerate(concurrent.futures.as_completed(pending), 1):
            path, name = pending[future]
            if future.exception():
                failures.append((name, str(future.exception())))
            else:
                save(path, {**future.result(), "platform": platform.platform()})

            if index % 100 == 0:
                print(f"{index}/{len(pending)} unit packages", flush=True)

    if failures:
        raise RuntimeError(f"{len(failures)} incomplete unit packages: {failures[:5]}")

    if study.digest(Path(command[0])) != spec["compiler_sha256"]:
        raise RuntimeError("Compiler changed during sweep")

    if shard is not None:
        return {"directory": directory.name, "shard": list(shard), "versions": len(jobs), "fresh": len(pending)}

    save(BASE / "sweep.json", [spec, jobs])
    return {**spec, "versions": len(jobs)}


def report():
    spec, jobs = load(BASE / "sweep.json")
    if spec["scanner_sha256"] != study.digest(Path(__file__)) or spec["census_revision"] != census.revision():
        raise ValueError("Stale unit sweep")

    counts = collections.Counter()
    exceptions = []
    for job in jobs:
        package, version, _ = job
        record = load(BASE / key(spec) / (key(job) + ".json"))
        if (record["package"], record["version"]) != (package, version):
            raise ValueError("Mismatched unit checkpoint")

        scan = census.read(job)
        entries = {(path, digest) for path, digest, *_ in scan["entries"]}
        for digest, unit in record["files"].items():
            counts["compiled"] += 1
            path = next((p for names in unit["paths"] for p in names if (p, digest) in entries), None)
            if not path or scan["issues"] or path in scan["errors"]:
                counts["unverified"] += 1
                continue

            (old, warning), (new, diagnostic) = unit["modes"]
            counts["verified"] += 1
            counts["c++26_accepted"] += old == 0
            counts["c++26_deprecated"] += old == 0 and warning
            counts["c++26_warning"] += warning
            counts["c++2d_accepted"] += new == 0
            counts["c++2d_diagnostic"] += diagnostic
            counts["accepted_both"] += old == new == 0
            counts["rejected_both"] += old == new == 1
            counts["lost_acceptance"] += old == 0 and new == 1
            counts["loss_with_diagnostic"] += old == 0 and new == 1 and diagnostic
            counts["gained_acceptance"] += old == 1 and new == 0
            counts["timeouts"] += "timeout" in (old, new)
            crash = any(code not in (0, 1, "timeout") for code in (old, new))
            counts["crashes"] += crash
            if old != new or warning or diagnostic or crash or old == "timeout":
                exceptions.append([package, version, path, digest, old, warning, new, diagnostic])

    columns = ["package", "version", "path", "sha256", "c++26_status", "warning", "c++2d_status", "diagnostic"]
    return {**spec, "versions": len(jobs), "counts": counts, "exception_columns": columns, "exceptions": exceptions}
