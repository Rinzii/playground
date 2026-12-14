import argparse
import contextlib
import io
import json
import os
import sys

from . import audit, builds, census, compatibility, confirm, fork, influence, isolate, observe, parallel, report, study, targets, units


def run(step, shard=None, merge=False):
    if step == "report":
        if compatibility.RUN.exists() or influence.COPIES.exists():
            return compatibility.results(compatibility.RUN.exists())

        return report.report()

    compiler = os.environ.get("P4494_CLANG")

    if step == "targets":
        return targets.create()["coverage"]

    if step == "confirm":
        return confirm.run(compiler, shard, merge)

    if step in ("all", "study", "fork", "units") and not compiler:
        raise ValueError("Set P4494_CLANG to the P4494R0 clang++ executable.")

    if shard and step == "scan":
        return parallel.scan(*shard)

    if shard and step == "study":
        plugin = observe.build(compiler)
        isolate.preflight(compiler, plugin)

        return {"builds": builds.run(compiler, plugin, shard=shard), "units": units.run(compiler, shard=shard)}

    if step == "search":
        path = census.BASE / "search.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            study.save(path, study.search())

        capture = json.loads(path.read_bytes())
        with io.StringIO() as stream:
            audit.controls(capture["rows"], stream)
            match = capture["query"] == study.DCS_QUERY and stream.getvalue() == audit.CONTROLS.read_text()

        return {"date": capture["date"], "matching_lines": capture["total"], "controls_match": match}

    if step in ("scan", "all"):
        scan = census.main()
        if step == "scan":
            return scan

    if step in ("audit", "all", "source"):
        checksum = audit.build()
        if step == "audit":
            return {"evidence_sha256": checksum}

    if step == "source":
        compatibility.sources()

        return compatibility.results(False)

    if step in ("units", "study"):
        report.load()
        audit.checkpoints()

    measurements = {}
    if step != "units":
        measurements["fork"] = fork.verify(compiler, report.load()["controls"]["probes"])

    if step != "fork":
        units.run(compiler, require_complete=merge)
        measurements["units"] = units.report()
        measurements["units"]["rechecks"] = fork.repeat(compiler, measurements["units"])
        measurements["units"]["selection"] = "distinct_ellipsis_bearing_cpp_contents_within_each_small_source_version"
        measurements["units"]["mode"] = "standalone_syntax_only_system_headers"
        measurements["units"]["package_builds"] = 0

    if step in ("study", "all"):
        if not merge:
            compatibility.sources()

        compatibility.collect(compiler, measurements, require_complete=merge)

        measurements = compatibility.results(True)
        if step == "all":
            measurements["direct_confirmation"] = confirm.run(compiler)

        return measurements

    return measurements


def main():
    parser = argparse.ArgumentParser(description="P4494R0, Debian sid, JSON output")
    parser.add_argument("step", choices=["report", "all", "study", "scan", "source", "audit", "search", "fork", "units", "targets", "confirm"],
                        default="report", nargs="?", help="scan downloads sid. source audits the scan without package builds. "
                        "all and study include builds with P4494_CLANG. search uses DCS_API_KEY.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--shard", type=int, nargs=2, metavar=("INDEX", "COUNT"), help="Zero-based partition")
    mode.add_argument("--merge", action="store_true", help="Require complete study or confirmation checkpoints")
    args = parser.parse_args()
    if args.shard and (args.step not in ("scan", "study", "confirm") or not 0 <= args.shard[0] < args.shard[1] <= 256):
        parser.error("Use scan, study or confirm with 0 <= INDEX < COUNT <= 256")

    if args.merge and args.step not in ("study", "confirm"):
        parser.error("Use --merge with study or confirm")

    try:
        with contextlib.redirect_stdout(sys.stderr):
            measurements = run(args.step, args.shard, args.merge)
    except (FileNotFoundError, ValueError) as error:
        parser.error(str(error))

    print(json.dumps(measurements, indent=2, allow_nan=False))
