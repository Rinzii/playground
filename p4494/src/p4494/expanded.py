import collections
import concurrent.futures
import contextlib
import gzip
import hashlib
import heapq
import json
import tarfile
import time

from . import audit, census, measure, postimage, study, units


BASE = census.BASE.parent / "expanded"
EXTRA = BASE / "extra"
LIMITS = {"cpp": (2500, 2400, 2100), "h": (800, 600, 550), "bare": (400, 400, 250)}
REVISION = "fd1202f00dac5cc10c0f91c183bba74276dda05dae82c529bbd5bad76c36b5a3"
IDS_SHA = "672848a4a01f30d02fcf377164947573287ccdbfe651a33b9e39e8faa39c5fd3"
DRAW_SHA = "81d32eb2036b0dbb716ff10850e9f19c182c0ed076afa11531f124aaaa4a943f"


def extra(job):
    return EXTRA / (units.key(job) + ".json")


def encoded(rows):
    return "".join(json.dumps(row) + "\n" for row in rows).encode()


def save(path, rows):
    return audit.save(path, encoded(rows))


def select(work):
    if census.revision() != REVISION:
        raise ValueError("Unexpected census revision")

    limits = {scope: dict(zip(audit.TIERS, counts)) for scope, counts in LIMITS.items()}
    design = {
        "scanner_sha256": REVISION, "seed": measure.SEED, "exclusion": "known",
        "sampling": "ascending_id_without_replacement", "limits": limits, "unit": "source_package_version_file",
        "reuse": "prior_labels_by_id", "missing": "uncertain",
    }

    audit.save(BASE / "design.json", (json.dumps(design, indent=2) + "\n").encode())

    candidates = collections.defaultdict(list)
    excerpts = {}
    for package, version, archives in work:
        record = census.read((package, version, archives))
        for row in record["entries"]:
            if len(row) < 9:
                continue

            path, digest, _, tier, code, _, _, matches, snippets = row
            if snippets and snippets[-1] is not None:
                excerpts[digest] = snippets

            if audit.verified(digest, matches):
                continue

            scope = census.scope(path)
            origin = audit.role(path) if scope == "cpp" else None
            candidates[scope, tier].append([code, scope, tier, origin, package, version, path, digest])

    selected = []
    for scope in audit.SCOPES:
        for tier, n in limits[scope].items():
            selected.extend(heapq.nsmallest(n, candidates[scope, tier]))

    if hashlib.sha256("".join(row[0] for row in selected).encode()).hexdigest() != IDS_SHA:
        raise ValueError("Unexpected expanded draw")

    for path in EXTRA.glob("*.json"):
        excerpts.update(units.load(path))

    for row in selected:
        row.append(excerpts.get(row[7]))

    return selected


def excerpts(content):
    sites = []
    study.lexer()(content, len(content), study.SITE(lambda *site: sites.append(site)))
    tokens = {offset: close != offset for _, offset, close in sites}
    snippets = []
    for offset, end in measure.spellings(content):
        start = max(0, offset - 130)
        stop = min(len(content), end + 58, offset + 100)
        snippets.append([offset, tokens.get(offset), content[start:stop].decode("utf-8", "replace")])

    return snippets


def recover(job, targets, extract=excerpts):
    package, _, files = job
    upstream = next((f for f in files if ".orig.tar." in f[0]), None)
    packaging = next((f for f in files if f[0].endswith(".diff.gz") or ".debian.tar." in f[0]), None)
    matched = {}
    base = {}

    def capture(path, body):
        if path in targets and hashlib.sha256(body).hexdigest() == targets[path]:
            matched[targets[path]] = extract(body)

    with contextlib.ExitStack() as stack:
        changes = []
        if packaging:
            source = stack.enter_context(census.get_archive(*packaging))
            if packaging[0].endswith(".diff.gz"):
                changes = [(packaging[0], gzip.decompress(source.read()))]
            else:
                changes = list(postimage.series(source, upstream))
                source.seek(0)

        series = postimage.prepare(changes)
        for archive in files:
            name = archive[0]
            if name.endswith(".diff.gz"):
                continue

            component = name.rpartition(".orig-")[2].split(".tar.")[0] + "/" if ".orig-" in name else ""
            handle = contextlib.nullcontext(source) if archive == packaging else census.get_archive(*archive)
            with handle as stream, tarfile.open(fileobj=stream, stream=True) as tree:
                for path, body in census.members(tree, package, component, series.wanted, archive != packaging):
                    if body is None:
                        continue

                    if path in series.wanted:
                        base[path] = body
                    elif path in targets:
                        capture(path, body)
                        if len(matched) == len(targets):
                            return matched

    images, _ = series.apply(base)
    for path, body in images.items():
        capture(path, body)

    return matched


def refill(work, selected):
    targets = collections.defaultdict(dict)
    missing = collections.defaultdict(list)
    for row in selected:
        if not row[8]:
            missing[row[7]].append(row)

    for rows in missing.values():
        row = rows[0]
        targets[row[4], row[5]][row[6]] = row[7]

    jobs = [(job, targets[job[:2]]) for job in work if job[:2] in targets]
    started = time.monotonic()
    print(len(jobs), "jobs", len(missing), "contents", flush=True)
    with concurrent.futures.ProcessPoolExecutor(9) as pool:
        pending = {pool.submit(recover, job, paths): job[:2] for job, paths in jobs}
        for index, future in enumerate(concurrent.futures.as_completed(pending), 1):
            if future.exception():
                print(pending[future], future.exception(), flush=True)
            else:
                for digest, snippets in future.result().items():
                    for row in missing.pop(digest):
                        row[8] = snippets

            if index % 100 == 0 or index == len(jobs):
                print(index, "jobs", len(missing), "left", int(time.monotonic() - started), "s", flush=True)

    return missing


def finish(selected):
    body = encoded(selected)
    if hashlib.sha256(body).hexdigest() != DRAW_SHA:
        raise ValueError("Expanded evidence differs from the recorded draw")

    for scope in audit.SCOPES:
        for tier in audit.TIERS:
            save(BASE / f"{scope}-{tier}.jsonl", [row for row in selected if row[1:3] == [scope, tier]])

    return audit.save(BASE / "draw.jsonl", body)


def draw():
    BASE.mkdir(parents=True, exist_ok=True)
    work = census.schedule()
    selected = select(work)
    path = BASE / "draw.jsonl"
    if path.exists():
        if study.digest(path) != DRAW_SHA:
            raise ValueError("Unexpected expanded draw checksum")

        with path.open(encoding="utf-8") as stream:
            for row, line in zip(selected, stream, strict=True):
                cached = json.loads(line)
                if row[:8] != cached[:8]:
                    raise ValueError("Unexpected cached selection")

                if not row[8]:
                    row[8] = cached[8]
    elif missing := refill(work, selected):
        raise RuntimeError(f"{len(missing)} unavailable files in expanded draw")

    return finish(selected)
