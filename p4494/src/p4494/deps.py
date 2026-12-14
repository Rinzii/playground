import hashlib
import json
import lzma
import os
import shutil
import subprocess
import sys

from . import audit, census, study, units


INVENTORY = study.ROOT / "builds" / "dependencies"


def requirements(jobs):
    selected = {tuple(job[:2]) for job in jobs}
    requests = {}
    for component, (sha, _) in census.INDEXES.items():
        if not any(name.startswith(component + "/") for name, _ in selected):
            continue

        with lzma.open(census.index(component, "Sources.xz", sha), "rt") as stream:
            for stanza in stream.read().split("\n\n"):
                fields = dict(line.split(": ", 1) for line in stanza.replace("\n ", " ").replace("\n\t", " ").splitlines()
                              if line.startswith(("Package: ", "Version: ", "Build-")))
                if not fields:
                    continue

                key = component + "/" + fields["Package"], fields["Version"]
                if key in selected:
                    requests[key] = tuple(", ".join(fields[name + suffix] for suffix in ("", "-Arch", "-Indep")
                                                   if name + suffix in fields)
                                          for name in ("Build-Depends", "Build-Conflicts"))

    if requests.keys() != selected:
        raise ValueError("Missing Debian build metadata")

    return requests


def assigned(rows, shard):
    subset = units.assigned(rows, shard)
    if not shard or shard[1] == 1 or not os.environ.get("P4494_SYSROOT"):
        return subset

    index, count = shard
    requests = requirements(rows)
    selected = []
    for position, row in enumerate(rows):
        depends, _ = requests[tuple(row[:2])]
        slot = position % count
        if "libcurl4-gnutls-dev" in depends and slot % 2:
            slot -= 1
        elif "libcurl4-openssl-dev" in depends and slot % 2 == 0:
            slot += 1 if slot + 1 < count else -1

        if slot == index:
            selected.append(row)

    return selected


def fits(plan, free):
    archives = sum(int(line.split()[-2]) for line in plan.splitlines() if line.startswith("'"))
    amount, marker, _ = plan.partition("After this operation, ")[2].partition(" of additional disk space")
    if not marker:
        return not archives

    size, unit = amount.split()
    installed = float(size) * 1000 ** ("B", "kB", "MB", "GB", "TB").index(unit)

    return archives + installed + (4 << 30) <= free


def install(root, target, requests):
    clauses = list(dict.fromkeys(clause for depends, conflicts in requests
                                for clause in (depends, "Conflicts: " + conflicts if conflicts else "") if clause))
    if not clauses:
        return {}

    apt = [*target, "apt-get", "--no-install-recommends", "--no-remove", "-y",
           "-o", "APT::Keep-Downloaded-Packages=false", "-o", "Dpkg::Use-Pty=0", "satisfy", *clauses]
    plan = subprocess.run([*apt, "--print-uris"], capture_output=True, text=True)
    if not plan.returncode and fits(plan.stdout, shutil.disk_usage(root).free):
        subprocess.run(apt, check=True, stdout=sys.stderr)

        return {}

    if len(requests) > 1:
        half = len(requests) // 2

        return install(root, target, requests[:half]) | install(root, target, requests[half:])

    reason = (plan.stderr or plan.stdout).strip()[-2000:] if plan.returncode else "disk_space_check_failed"

    return {requests[0]: reason}


def resolve(jobs):
    root = os.environ.get("P4494_SYSROOT")
    if not root or not jobs:
        return {}

    requests = requirements(jobs)
    target = ["sudo", "-n", "chroot", root, "env", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"]
    ordered = sorted(requests.values(), key=lambda pair: "libcurl4-" not in pair[0])
    failures = install(root, target, ordered)
    subprocess.run([*target, "apt-get", "check"], check=True, stdout=sys.stderr)

    packages = subprocess.check_output([*target, "dpkg-query", "-W", "-f=${binary:Package}=${Version}\\n"], text=True)
    inventory = json.dumps(packages.splitlines(), indent=2).encode()
    INVENTORY.mkdir(parents=True, exist_ok=True)
    digest = audit.save(INVENTORY / (hashlib.sha256(inventory).hexdigest() + ".json"), inventory)

    checks = {}
    for key, (depends, conflicts) in requests.items():
        command = [*target, "dpkg-checkbuilddeps", "-d", depends, "-c", conflicts, "/dev/null"]
        check = subprocess.run(command, capture_output=True, text=True)
        if check.returncode not in (0, 1):
            raise RuntimeError(check.stderr)

        checks[key] = {"unmet": "", "installed_sha256": digest}
        if check.returncode:
            checks[key]["unmet"] = check.stderr.strip() or "dpkg-checkbuilddeps failed"
            checks[key]["resolution"] = failures.get((depends, conflicts), "unmet_after_install")

    return checks
