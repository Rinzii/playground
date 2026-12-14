import csv
import json

from . import audit, builds, design, effects, expanded, families, impact, influence, isolate
from . import migrate, observe, population, report, stewards, study, units, varargs


BASE = study.ROOT / "compatibility"
RUN = BASE / "run.json"
INPUTS = {
    population.BASE / "strata.json": "8fe5f25dca22fe97c54cfc483cecb135f45f71027a861c48a04a1021faec14bd",
    population.BASE / "stewards.json": "fa68c33c640c9965bdb3677afcbd71a936cae627fceb43ca0e788ae8f84dfd3e",
    influence.FRAME: "e5b26e63b919e2955b550315bccd051fb7e1876edbcbd616dafc684206a0ada3",
    influence.COPIES: "501415b31f81574f185f093f3727f21c5fd5ad5a2e0c796b3d53401104a95ebc",
    families.BASE / "draw.jsonl": varargs.DRAW_SHA,
    expanded.BASE / "draw.jsonl": expanded.DRAW_SHA,
    impact.LABELS: "ce45877564538f24250f55a3314aefbb9a7bb483c4f674efd10b8e4a378963f0",
}


def check(artifacts):
    for path, digest in artifacts.items():
        if study.digest(path) != digest:
            raise ValueError(f"Mismatch in {path.name}")


def sources():
    population.main()
    stewards.main()
    expanded.draw()
    families.draw()
    influence.prepare()
    check(INPUTS)


def collect(compiler, trials, require_complete=False):
    check(INPUTS)
    plugin = observe.build(compiler)
    if not require_complete:
        isolate.preflight(compiler, plugin)

    sweep = builds.run(compiler, plugin, require_complete=require_complete)
    directory = design.ROOT / sweep["directory"]
    rechecks = effects.repeat(directory, population.lines(directory / "pairs.jsonl"), compiler, plugin,
                              require_complete=require_complete)
    migration = migrate.run(compiler)
    BASE.mkdir(exist_ok=True)
    units.save(RUN, {"builds": sweep, "migration": migration, "rechecks": rechecks, **trials})


def results(with_builds):
    check(INPUTS)
    manifest = design.select()
    strata = json.loads((population.BASE / "strata.json").read_bytes())
    check({population.BASE / name: digest for name, digest in strata["artifacts"].items()})
    stewardship = json.loads((population.BASE / "stewards.json").read_bytes())
    metadata = {r["package"]: r for r in population.lines(population.BASE / "projects.jsonl")}
    for name, row in metadata.items():
        row["organization"] = stewardship["packages"][name]

    pilot, pilot_ids, sample, projects = impact.inputs()
    files = impact.file_rates(pilot, pilot_ids, sample)
    files["distinct_cpp"] = influence.distinct(sample, projects, pilot_ids, files["scopes"]["cpp"])
    observed, screens = impact.screening(manifest, projects, metadata)
    strata_rates = influence.summarize(sample, pilot_ids, metadata)
    if strata_rates["all_fraction"] != files["scopes"]["cpp"]["estimated_fraction"]:
        raise ValueError("Package and file estimates disagree")

    source_rates, usage = varargs.analyze()
    if usage.keys() != observed.keys():
        raise ValueError("Incomplete project varargs sample")

    screens["varargs"] = source_rates
    measurements = report.report()
    measurements["source_exclusions"] = measurements.pop("excluded_endpoints")
    measurements["pilot_audit"] = measurements.pop("audit")
    measurements["audit"] = files
    measurements["extension_sha256"] = study.digest(impact.LABELS)
    sampling = ("seed", "sample", "population", "unit", "draw", "frame_sha256")
    measurements["project_sampling"] = {k: manifest[k] for k in sampling}
    measurements["project_screening"] = screens
    measurements["file_strata"] = strata_rates
    measurements["strata_definitions"] = {**strata["definitions"], "organization": stewardship["criterion"]}
    if not with_builds:
        return measurements

    run = units.load(RUN)
    migration = run["migration"]
    for check_run in (migration, run["units"], run["fork"]):
        if check_run["compiler_sha256"] != run["builds"]["compiler"]:
            raise ValueError("Compiler mismatch")

    check({migrate.BASE / name: digest for name, digest in migration["artifacts"].items()})
    outcomes, experiment = effects.analyze(manifest, run["builds"])
    experiment["rechecks"] = {"timeout_multiplier": 3, "included_in_primary": False, "outcomes": run["rechecks"]}
    for outcome in outcomes:
        if outcome["arm"] == "random":
            outcome["screen"] = observed[outcome["package"]]

    directory = design.ROOT / run["builds"]["directory"]
    lines = "".join(json.dumps(row, sort_keys=True) + "\n" for row in outcomes)
    experiment["outcomes_sha256"] = audit.save(directory / "outcomes.jsonl", lines.encode())
    experiment["strata"] = impact.stratify(outcomes, observed, metadata, usage)
    with (migrate.BASE / "files.csv").open() as stream:
        sites = {r["id"]: int(r["preserved_sites"]) for r in csv.DictReader(stream)}

    measurements["project_sampling"] = {k: v for k, v in manifest.items() if k != "rows"}
    for key in ("source_bytes_limit", "timeouts_seconds"):
        measurements["project_sampling"]["original_" + key] = manifest[key]
        measurements["project_sampling"][key] = run["builds"].get(key, manifest[key])

    measurements["project_builds"] = experiment
    measurements["confirmed_cpp"] = impact.confirmed(sample, projects, metadata, sites)
    measurements.update({key: run[key] for key in ("fork", "units", "migration")})

    return measurements
