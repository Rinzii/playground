import concurrent.futures
import contextlib
import functools
import gzip
import hashlib
import json
import lzma
import tarfile
import time
from pathlib import Path

from . import study as p
from .fetch import get_archive


INDEXES = {
    "main": ("e4d1732c6f0f7f25246466a556b03c7e55f3a63a02837ea3acd988d677ee11cf",
               "4f0d3e1b58084e2776ac4e2f2a125e73d68deeb030b42eea45de978d2bf20c78"),
    "contrib": ("9fc03702e0ab7988eced3352e5e8728b069202a6f2174366143bf00c98e1d9b5",
               "588c5e37385fc26035588295ff251f729819ceec008db90f419cde848061be96"),
    "non-free-firmware": ("8e8abb33eccdc10d2fa65b6503f47c7ad81ea17ebec2ab4402b19f547cdabd47",
               "7155e088acd616e519c1899ec0083edb94fed101c4ed7d1c4ad08cf78f1b56d8"),
    "non-free": ("d86feb60672d9d0c78adef4eeb8535484b7d5f728c41b3ea5f49eaed7ceccaa6",
               "cecd4ee79899964a72ff745d15ff76b32a3e074b88b2bd90f2c460cdb694da3a"),
}
CXX = tuple(".C .cc .CC .cp .cpp .cxx .c++ .CPP .CXX .ii .cppm .ccm .cxxm .c++m .ixx .mpp .H .hh .HH .hpp .hxx .h++ .HPP .HXX .ipp .tpp .tcc .inl .icc .txx".split())
TARBALLS = (".tar", ".tgz", ".tbz", ".txz", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.lzma", ".tar.zst")
BUNDLES = frozenset((
    "contrib/xtrs main/afio main/cde main/collectl main/convmv main/cthumb main/daemonlogger main/fp-units-win "
    "main/freefem++ main/giac main/gnome-extra-icons main/golang-github-opencontainers-runtime-tools main/kma "
    "main/kobodeluxe main/latex-cjk-japanese-wadalab main/libbio-das-lite-perl main/libcurses-perl "
    "main/libgit-pureperl-perl main/libpst main/libxml-hash-lx-perl main/lirc-compat-remotes main/o-saft "
    "main/openjdk-8 main/openthesaurus main/pantomime main/sablecc main/salmon main/scowl main/sdl-sound1.2 "
    "main/stalin main/swissknife main/trace2dbest main/vnlog main/wcstools main/whalebuilder "
    "main/wzip main/x11-session-utils main/xracer non-free/album-data non-free/mpi-specs"
).split())
BASE = p.ROOT / "patched"


def index(component, filename, sha):
    path = p.ROOT / (filename if component == "main" else component + "-" + filename)
    directory = "source/" if filename == "Sources.xz" else ""
    p.download(f"dists/sid/{component}/{directory}{filename}", path, sha)
    return path


def scope(path):
    if path.endswith(CXX):
        return "cpp"

    if path.endswith(".h"):
        return "h"

    if "." not in path.rpartition("/")[2].lstrip(".").rstrip("."):
        return "bare"

    return None


def schedule():
    work = []
    for component, (sha, _) in INDEXES.items():
        with lzma.open(index(component, "Sources.xz", sha), "rt", encoding="utf-8") as stream:
            for entry in stream.read().strip().split("\n\n"):
                fields = dict(line.split(": ", 1) for line in entry.splitlines()
                              if line.startswith(("Package: ", "Version: ", "Directory: ")))
                files = []
                for line in entry.split("\nChecksums-Sha256:\n")[1].splitlines():
                    if not line.startswith(" "):
                        break

                    digest, size, name = line.split()
                    if name.endswith((".dsc", ".asc")):
                        continue

                    if ".tar." not in name and not name.endswith(".diff.gz"):
                        raise ValueError(name)

                    files.append((fields["Directory"] + "/" + name, digest, int(size)))

                work.append((component + "/" + fields["Package"], fields["Version"], files))

    if len(work) != 44231 or len({(pkg, ver) for pkg, ver, _ in work}) != len(work):
        raise ValueError("Unexpected source versions")

    return sorted(work, key=lambda job: -sum(size for _, _, size in job[2]))


@functools.cache
def revision():
    modules = ("census.py", "measure.py", "postimage.py", "lexer.cpp", "controls.csv")
    return hashlib.sha256("".join(p.digest(Path(__file__).with_name(m)) for m in modules).encode()).hexdigest()


def checkpoint(job):
    key = hashlib.sha256(json.dumps([revision(), job]).encode()).hexdigest()
    return BASE / "versions" / key[:2] / (key + ".gz")


def read(job):
    with gzip.open(checkpoint(job)) as stream:
        signature = stream.readline().strip()
        body = stream.read()

    if hashlib.sha256(body).hexdigest().encode() != signature:
        raise ValueError(f"Invalid record for {job[:2]}")

    return json.loads(body)


def members(tree, package, component, wanted, strip=True):
    gcc = package.partition("/")[2].startswith("gcc-")
    for member in tree:
        name = member.name.removeprefix("./")
        bundle = package in BUNDLES and name.endswith(TARBALLS) and name.count("/") <= 1
        if member.isfile() and ((gcc and name.endswith(".tar.xz")) or bundle):
            with tarfile.open(fileobj=tree.extractfile(member), stream=True) as inner:
                for path, content in members(inner, "", "", set()):
                    yield name + "/" + path, content

            continue

        raw = component + name
        stripped = component + name.partition("/")[2]
        path = stripped if strip and stripped in wanted and raw not in wanted else raw
        if not scope(path) and path not in wanted:
            continue

        if member.isfile():
            yield path, tree.extractfile(member).read()
        elif member.issym() or member.islnk():
            yield path, None


def inspect(job):
    from . import postimage
    from .measure import measure

    package, version, files = job
    upstream = next((file for file in files if ".orig.tar." in file[0]), None)
    packaging = next((file for file in files if ".debian.tar." in file[0] or file[0].endswith(".diff.gz")), None)
    base = {}
    entries = {}
    changes = []
    with contextlib.ExitStack() as stack:
        if packaging:
            source = stack.enter_context(get_archive(*packaging))
            if packaging[0].endswith(".diff.gz"):
                with gzip.GzipFile(fileobj=source, mode="rb") as diff:
                    changes = [(packaging[0], diff.read())]
            else:
                changes = list(postimage.series(source, upstream))
                source.seek(0)

        series = postimage.prepare(changes)
        for archive in files:
            name = archive[0]
            if name.endswith(".diff.gz"):
                continue

            component = name.rpartition(".orig-")[2].split(".tar.")[0] + "/" if ".orig-" in name else ""
            handle = contextlib.nullcontext(source) if archive == packaging else get_archive(*archive)
            with handle as stream, tarfile.open(fileobj=stream, stream=True) as tree:
                for path, content in members(tree, package, component, series.wanted, archive != packaging):
                    if content is None:
                        entries[path] = [path, "link"]
                    elif path in series.wanted:
                        base[path] = content
                    else:
                        entries[path] = measure(package, version, path, content)

    images, errors = series.apply(base)
    for path, content in images.items():
        if scope(path):
            entries[path] = measure(package, version, path, content)

    return {"entries": list(entries.values()), "patches": len(changes), "issues": series.issues,
            "errors": errors, "modified": sum(path in base and base[path] != text for path, text in images.items()),
            "created": len(images.keys() - base.keys()), "deleted": len(base.keys() - images.keys() - errors.keys())}


def run(job):
    path = checkpoint(job)
    try:
        if path.exists():
            read(job)
            return

        body = json.dumps(inspect(job), sort_keys=True, separators=(",", ":")).encode("ascii")
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_suffix(f".{time.time_ns()}.part")
        with gzip.open(part, "xb", compresslevel=2) as stream:
            stream.write(hashlib.sha256(body).hexdigest().encode() + b"\n" + body)

        part.rename(path)
    except Exception as error:
        return f"{job[:2]} {error!r}"


def main():
    BASE.mkdir(parents=True, exist_ok=True)
    print(p.build(), revision(), flush=True)
    work = schedule()
    failures = []
    started = time.monotonic()
    with concurrent.futures.ProcessPoolExecutor(10) as pool:
        jobs = [pool.submit(run, job) for job in work]
        for count, job in enumerate(concurrent.futures.as_completed(jobs), 1):
            error = job.result()
            if error:
                failures.append(error)
                print(error, flush=True)

            if count % 500 == 0 or count in (1, 10, 50, len(work)):
                print(f"{count}/{len(work)} versions in {time.monotonic() - started:.0f}s, {len(failures)} errors", flush=True)

    if failures:
        raise RuntimeError(f"{len(failures)} incomplete versions")

    return {"versions": len(work), "errors": 0}
