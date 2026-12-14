import collections
import concurrent.futures
import json

from . import audit, census, design, expanded, study, units


BASE = study.ROOT / "families"


def candidates(job):
    package, version, _ = job
    scan = census.read(job)
    rows = []
    for entry in scan["entries"]:
        if len(entry) < 9:
            continue

        path, digest, _, tier, code, _, _, _, snippets = entry
        scope = census.scope(path)
        if tier != "direct" and (scope != "cpp" or tier != "other_token"):
            continue

        role = audit.role(path) if scope == "cpp" else None
        rows.append([code, scope, tier, role, package, version, path, digest, snippets])

    path = expanded.extra(job)
    if path.exists():
        recovered = units.load(path)
        for row in rows:
            if row[7] in recovered:
                row[8] = recovered[row[7]]

    missing = {r[6]: r[7] for r in rows if not r[8] or r[8][-1] is None}
    if missing:
        recovered = expanded.recover(job, missing)
        for row in rows:
            if row[6] in missing:
                row[8] = recovered.get(row[7])

    return rows


def draw():
    manifest = design.select()
    targets = {(p, v) for p, v, arm in manifest["rows"] if arm == "random"}
    work = [job for job in census.schedule() if job[:2] in targets]
    if len(work) != len(targets):
        raise ValueError("Project versions unavailable")

    BASE.mkdir(exist_ok=True)
    spec = {"plan": study.digest(design.ROOT / "plan.json"), "scanner": census.revision(),
            "cpp": ["direct", "other_token"], "h": ["direct"], "bare": ["direct"]}
    audit.save(BASE / "plan.json", json.dumps(spec, sort_keys=True).encode())
    rows = []
    with concurrent.futures.ProcessPoolExecutor(2) as pool:
        pending = {}
        for job in reversed(work):
            path = BASE / (units.key(job) + ".json")
            if path.exists():
                rows.extend(units.load(path))
            else:
                pending[pool.submit(candidates, job)] = path

        for i, future in enumerate(concurrent.futures.as_completed(pending), 1):
            selected = future.result()
            units.save(pending[future], selected)
            rows.extend(selected)
            if i % 50 == 0:
                print(i, "versions", len(rows), "candidate files", flush=True)

    counts = collections.Counter(f"{r[1]}_{r[2]}" for r in rows)
    checksum = expanded.save(BASE / "draw.jsonl", sorted(rows))

    return {"draw_sha256": checksum, "projects": len(targets), "counts": counts,
            "incomplete": sum(not row[8] for row in rows)}
