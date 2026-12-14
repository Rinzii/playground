import concurrent.futures
import csv
import functools
import os

from . import audit, census, expanded, fetch, impact, migrate, population, report, study, units


def partition(work, index, count):
    loads = [0] * count
    selected = []
    for job in work:
        worker = min(range(count), key=loads.__getitem__)
        loads[worker] += sum(size for _, _, size in job[2]) + 128_000
        if worker == index:
            selected.append(job)

    return selected


@functools.cache
def sampled():
    codes = {}
    for labels in (report.LABELS, impact.LABELS):
        with labels.open(encoding="utf-8") as stream:
            codes.update((row["id"], row["status"]) for row in csv.DictReader(stream))

    return codes


def targets(entries):
    labels = sampled()
    missing = {}
    wanted = {}
    for row in entries:
        if len(row) != 9:
            continue

        path, digest, _, _, code, _, _, matches, snippets = row
        if code in labels and (not snippets or snippets[-1] is None):
            missing[path] = digest

        if labels.get(code) == "observed" or audit.verified(digest, matches):
            wanted[path] = digest

    return missing, wanted


def inspect(job):
    if census.checkpoint(job).exists():
        audit.exposed(job, census.read(job)["issues"])
        return

    with fetch.package():
        error = census.run(job)
        if error:
            raise RuntimeError(error)

        scan = census.read(job)
        audit.exposed(job, scan["issues"])
        entries = scan["entries"]
        if any(len(row) >= 3 and census.scope(row[0]) == "cpp" for row in entries):
            population.history(job)

        missing, wanted = targets(entries)
        if missing:
            recovered = expanded.recover(job, missing)
            units.save(expanded.extra(job), recovered)

        if wanted:
            units.save(migrate.checkpoint(job, wanted), migrate.capture(job, wanted))


def scan(index, count):
    study.build()
    audit.EXPOSED.mkdir(parents=True, exist_ok=True)
    (population.BASE / "dates").mkdir(parents=True, exist_ok=True)
    expanded.EXTRA.mkdir(parents=True, exist_ok=True)
    (migrate.BASE / "clauses").mkdir(parents=True, exist_ok=True)
    jobs = partition(census.schedule(), index, count)
    workers = min(6, os.process_cpu_count() or 1)
    with concurrent.futures.ProcessPoolExecutor(workers) as pool:
        pending = [pool.submit(inspect, job) for job in jobs]
        for n, task in enumerate(concurrent.futures.as_completed(pending), 1):
            task.result()
            if n % 200 == 0 or n == len(jobs):
                print(f"Shard {index + 1}/{count}: {n}/{len(jobs)} versions", flush=True)

    return {"shard": index, "shards": count, "versions": len(jobs), "revision": census.revision()}
