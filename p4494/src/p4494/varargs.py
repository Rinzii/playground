import collections
import csv
import json
from pathlib import Path

from . import audit, design, families, population, study


LABELS = Path(__file__).with_suffix(".csv")
DRAW_SHA = "3c83ced459c06f2fafa15ce07f20e5e74378505b365de47345a38f2aad93ef19"
LABEL_SHA = "b2aab52235181fbd50ff0dc663ca7939d813c9ed139fc8f7606b7b8f7419ca55"


def adjacent(offset, text):
    body = text.encode()
    i = min(offset, 130)
    if body[i:i + 3] != b"...":
        if "\ufffd" not in text or body.count(b"...") != 1:
            raise ValueError("Unlocated ellipsis in reviewed excerpt")

        i = body.index(b"...")

    def splice(fragment):
        return b"".join(line.rstrip()[:-1] if line.endswith((b"\r", b"\n")) and line.rstrip().endswith(b"\\")
                        else line for line in fragment.splitlines(keepends=True))

    left = splice(body[:i]).rstrip()
    right = splice(body[i + 3:]).lstrip()
    while left.endswith(b"*/") or b"//" in left.rpartition(b"\n")[2]:
        left = left.rpartition(b"/*" if left.endswith(b"*/") else b"//")[0].rstrip()

    while right.startswith((b"/*", b"//")):
        right = right.partition(b"*/" if right.startswith(b"/*") else b"\n")[2].lstrip()

    return left, right


def reviewed(projects):
    draw = families.BASE / "draw.jsonl"
    if study.digest(draw) != DRAW_SHA or study.digest(LABELS) != LABEL_SHA:
        raise ValueError("Varargs draw or annotations changed")

    labels = {}
    with LABELS.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            for offset in map(int, row["offsets"].split()):
                key = row["id"], offset
                if key in labels:
                    raise ValueError(f"Duplicate annotation {key}")

                labels[key] = row["category"]

    positive = {code for (code, _), kind in labels.items() if kind == "omitted"}
    counts = collections.Counter(uncertain=0)
    sites = []
    for code, scope, _, _, package, version, _, digest, excerpts in population.lines(draw):
        if scope != "cpp":
            continue

        if projects.get(package) != version:
            raise ValueError(f"Unexpected project version {package} {version}")

        counts["cpp_candidate_files"] += 1
        for offset, direct, text in excerpts:
            if direct is None:
                continue

            counts["lexer_tokens"] += 1
            counts["direct_tokens"] += direct
            if direct and code not in positive:
                continue

            left, right = adjacent(offset, text)
            if not direct and not (left.endswith(b",") and right.startswith(b")")):
                continue

            category = labels.pop((code, offset))
            if direct != (category == "omitted") or left.endswith(b"(Args...,") != (category == "pack_only"):
                raise ValueError(f"Annotation mismatch at {code} byte {offset}")

            counts[category] += 1
            if category in ("comma", "omitted", "pack_only"):
                sites.append((package, digest, offset, category))

    if labels:
        raise ValueError(f"{len(labels)} unmatched varargs labels")

    return counts, sites


def aggregate(rows):
    total = sum(rows.values())
    omitted = rows["omitted"]
    return {"comma": total - omitted, "omitted": omitted, "total": total,
            "omitted_per_thousand": 1000 * omitted / total if total else None}


def summarize(projects, sites):
    rows = {package: collections.Counter() for package in projects}
    for package, _, _, category in sites:
        rows[package][category] += 1

    counts = {package: row.total() for package, row in rows.items()}
    bands = collections.defaultdict(list)
    for package, total in counts.items():
        bands["0" if not total else "1-9" if total < 10 else "10+"].append(rows[package])

    totals = sum(rows.values(), collections.Counter())
    summary = {**aggregate(totals), "projects": len(rows), "using_projects": sum(bool(n) for n in counts.values()),
               "omitted_by_package": {p: r["omitted"] for p, r in rows.items() if r["omitted"]}, "bands": {}}
    for band, group in bands.items():
        summary["bands"][band] = {**aggregate(sum(group, collections.Counter())), "projects": len(group),
                                  "omitting_projects": sum(bool(r["omitted"]) for r in group)}

    return summary, counts


def analyze():
    plan = design.ROOT / "plan.json"
    if study.digest(plan) != json.loads((families.BASE / "plan.json").read_bytes())["plan"]:
        raise ValueError("Project selection changed")

    projects = {p: v for p, v, arm in json.loads(plan.read_bytes())["rows"] if arm == "random"}
    review, sites = reviewed(projects)
    fixed = [site for site in sites if site[3] != "pack_only"]
    primary, counts = summarize(projects, fixed)
    unique = {(digest, offset): (pkg, digest, offset, kind) for pkg, digest, offset, kind in fixed}
    if len(unique) != len(set(fixed)):
        raise ValueError("Shared content across projects or conflicting annotations")

    leave_one_out = [((primary["omitted"] - primary["omitted_by_package"].get(p, 0)) / (primary["total"] - n), p)
                     for p, n in counts.items()]
    summary = {
        "unit": "Reviewed source spelling in C++-suffix files with a fixed parameter before C varargs",
        "scope": "Declarations, definitions, lambdas and function types, including conditional branches and macro bodies",
        "limits": "Descriptive only. Spellings can repeat and need not be compiled. Macro expansions are unobserved.",
        "sensitivity": "All pack-only cases have Args... as the sole written parameter before C varargs.",
        "draw_sha256": DRAW_SHA, "labels_sha256": LABEL_SHA, "review": review, "primary": primary,
        "unique_file_content_and_offset": summarize(projects, unique.values())[0],
        "including_pack_only_types": summarize(projects, sites)[0],
        "leave_one_project_out": {key: {"omitted_fraction": fraction, "excluded": package}
                                  for key, (fraction, package) in (("min", min(leave_one_out)), ("max", max(leave_one_out)))},
    }
    return summary, counts


if __name__ == "__main__":
    summary, counts = analyze()
    evidence = {"summary": summary, "by_package": counts}
    audit.save(families.BASE / "varargs.json", (json.dumps(evidence, indent=2, sort_keys=True) + "\n").encode())
    print(json.dumps(summary, sort_keys=True))
