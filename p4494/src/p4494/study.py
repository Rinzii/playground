import ctypes
import functools
import hashlib
import http.client
import json
import math
import os
import shlex
import shutil
import subprocess
import sysconfig
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path


ROOT = Path.cwd() / "out" / "p4494"
MIRROR = "https://deb.debian.org/debian/"
SNAPSHOT = "https://snapshot.debian.org/archive/debian/20261213T211600Z/"
DCS_QUERY = (
    r"(?:\b(?:void|bool|char|wchar_t|short|int|long|float|double|signed|unsigned|size_t)\b[\w\s*&]*"
    r"|[*&]\s*\w+\s*|\.\.\.\s*(?:\w+\s*)?)\.\.\.\s*\)"
    r" path:\.(C|cc|CC|cp|cpp|cxx|c\+\+|CPP|CXX|ii|cppm|ccm|cxxm|c\+\+m|ixx|mpp|H|hh|HH|hpp|hxx|h\+\+|HPP|HXX|ipp|tpp|tcc|inl|icc|txx|h)$"
)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def download(relative, path, sha):
    if path.exists():
        if digest(path) != sha:
            raise ValueError(f"Checksum mismatch in {path}")

        return

    for attempt, base in enumerate((SNAPSHOT, MIRROR, SNAPSHOT)):
        url = base + urllib.parse.quote(relative, safe="/+")
        try:
            with tempfile.TemporaryDirectory(dir=path.parent) as directory:
                part = Path(directory) / path.name
                with urllib.request.urlopen(url, timeout=120) as response, part.open("xb") as stream:
                    shutil.copyfileobj(response, stream, 1024 * 1024)

                if digest(part) != sha:
                    raise ValueError(f"Checksum mismatch for {relative}")

                part.rename(path)

            return
        except (OSError, ValueError, http.client.HTTPException):
            if attempt == 2:
                raise

            time.sleep(5 * 2**attempt)


def save(path, content):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(content, stream, sort_keys=True)


def search():
    key = os.environ.get("DCS_API_KEY") or (Path.home() / ".config/dcs/apikey").read_text().strip()
    params = {"q": DCS_QUERY, "match_mode": "regexp"}
    previous = set()
    for attempt in range(2):
        connection = http.client.HTTPSConnection("codesearch.debian.net", timeout=600)
        try:
            started = time.monotonic()
            connection.request("GET", "/api/v1/search?" + urllib.parse.urlencode(params),
                               headers={"x-dcs-apikey": key, "User-Agent": "P4494R0/1"})
            response = connection.getresponse()
            if response.status != 200:
                raise RuntimeError(f"Debian Code Search HTTP {response.status}")

            rows = json.load(response)
        finally:
            connection.close()

        identities = {(row["package"], row["path"], row["line"]) for row in rows}
        if time.monotonic() - started >= 540 or not previous <= identities:
            raise RuntimeError("Possibly incomplete Debian Code Search response")

        token = response.getheader("X-Codesearch-Continuation-Token")
        if token and not attempt:
            previous = identities
            params["continuation_token"] = token
            time.sleep(15)
            continue

        total = int(response.getheader("X-Codesearch-Results", "-1"))
        if token or response.getheader("X-Codesearch-Speedbump") or total != len(rows) or total != len(identities):
            raise RuntimeError(f"Incomplete search, got {len(identities)} distinct rows for {total} reported")

        return {"query": DCS_QUERY, "date": response.getheader("Date"), "total": total, "rows": rows}


SITE = ctypes.CFUNCTYPE(None, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint)


def llvm_config(*options):
    override = os.environ.get("LLVM_CONFIG")
    config = shutil.which(override) if override else shutil.which("llvm-config") or shutil.which("llvm-config-23")
    if not config:
        raise FileNotFoundError(f"Cannot find {override or 'llvm-config'}. Set LLVM_CONFIG or update PATH.")

    return subprocess.check_output([config, *options], text=True).strip()


def compiler():
    return Path(llvm_config("--bindir")) / "clang++"


@functools.cache
def build():
    if override := os.environ.get("P4494_LEXER"):
        return Path(override).resolve(strict=True)

    version = llvm_config("--version")
    source = Path(__file__).with_name("lexer.cpp")
    suffix = sysconfig.get_config_var("SHLIB_SUFFIX")
    target = ROOT / f"lexer-{version}-{digest(source)[:16]}{suffix}"
    if not target.exists():
        ROOT.mkdir(parents=True, exist_ok=True)
        flags = shlex.split(llvm_config("--cxxflags"))
        ldflags = shlex.split(llvm_config("--ldflags"))
        libs = shlex.split(llvm_config("--libs"))
        subprocess.run([compiler(), "-shared", "-fPIC", "-O2", *flags, source, *ldflags, "-lclang-cpp", *libs,
                        "-o", target], check=True)

    return target


@functools.cache
def lexer():
    scan = ctypes.CDLL(str(build())).scan
    scan.argtypes = (ctypes.c_char_p, ctypes.c_uint, SITE)
    scan.restype = None
    return scan


def upper(population, draws, hits, groups=1):
    if not 0 <= hits <= draws <= population:
        raise ValueError("Inconsistent sample counts")

    if not draws or draws == hits:
        return population

    total = math.comb(population, draws)
    low, high = hits, population - draws + hits + 1
    while low + 1 < high:
        marked = (low + high) // 2
        tail = sum(math.comb(marked, k) * math.comb(population - marked, draws - k) for k in range(hits + 1))
        if 20 * groups * tail > total:
            low = marked
        else:
            high = marked

    return low
