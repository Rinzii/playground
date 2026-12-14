import collections
import hashlib
import json

from . import audit, census, study


ROOT = study.ROOT / "builds"
FRAME = study.ROOT / "population" / "frame.jsonl"
SEED = "0e7b4a1ef7de547e1bef99ef166e24edf2193ce48be92e57"
MAX_BYTES = 160_000_000
MODES = ("c++26", "c++2d")
CXX_FLAGS = ["-g0", "-O1", "-fno-lto"]
LIMITS = {"configure": 120, "build": 300, "test": 40, "patch": 30}
PLAN = {
    "snapshot": study.SNAPSHOT, "seed": SEED, "sample": 400, "small_cmake_supplement": 120,
    "frame_sha256": "11748a6dbba37c0e1b261bb557fcf6680a7b2207118f7e7938f37c96376826ba",
    "unit": "one_hash_selected_package_version_per_metadata_cluster",
    "draw": "ascending_seeded_sha256_without_replacement",
    "primary": "loss_of_build_acceptance_given_verified_cxx26_build",
    "failure": "any_failed_proposed_build_or_unresolved_comparison",
    "missing_baseline": "excluded_from_conditional_analysis_and_included_in_worst_case",
    "decision": "one_sided_95pct_upper_below_one_percent", "threshold": 0.01,
    "sensitivity": "all_incomplete_pairs_affected",
    "supplements": "small_cmake_and_prior_positive_controls_excluded_from_inference",
    "source_bytes_limit": 64_000_000, "timeouts_seconds": {"configure": 35, "build": 90, "test": 40, "patch": 10}, "modes": MODES,
    "audit": "simultaneous_95pct_exact_hypergeometric_18_groups_uncertain_as_positive",
    "subgroups": "descriptive_only",
}


def rank(label, value):
    return hashlib.sha256(f"{SEED}\0{label}\0{value}".encode()).digest()


def select():
    if study.digest(FRAME) != PLAN["frame_sha256"]:
        raise ValueError("Changed project sampling frame")

    groups = collections.defaultdict(list)
    with FRAME.open() as stream:
        for row in map(json.loads, stream):
            groups[row["cluster"]].append(row)

    projects = [min(rows, key=lambda r: rank("representative", r["package"])) for rows in groups.values()]
    projects.sort(key=lambda r: rank("sample", r["cluster"]))
    primary = projects[:PLAN["sample"]]
    small = [r for r in projects[PLAN["sample"]:] if "cmake" in r["top_builds"] and r["archive_bytes"] <= 2_000_000]
    chosen = {(r["package"], r["version"]): "random" for r in primary}
    chosen.update({(r["package"], r["version"]): "small_cmake" for r in small[:PLAN["small_cmake_supplement"]]})
    with (census.BASE / "known.jsonl").open() as stream:
        for _, _, package, version, *_ in map(json.loads, stream):
            chosen.setdefault((package, version), "control")

    rows = [[package, version, arm] for (package, version), arm in chosen.items()]
    ROOT.mkdir(exist_ok=True)
    manifest = {**PLAN, "population": len(projects), "rows": rows}
    audit.save(ROOT / "plan.json", json.dumps(manifest, sort_keys=True).encode())

    return manifest
