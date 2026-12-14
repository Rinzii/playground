import contextlib
import contextvars
import functools
import hashlib
import http.client
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


SNAPSHOT = "https://snapshot.debian.org/archive/debian/20261213T211600Z/"
HEADERS = {"User-Agent": "P4494R0/1"}
_archives = contextvars.ContextVar("archives", default=None)


@functools.cache
def mirror():
    return http.client.HTTPSConnection("deb.debian.org", timeout=120)


def copy_verified(response, relative, sha, size):
    archive = tempfile.SpooledTemporaryFile(max_size=32 * 1024 * 1024)
    try:
        checksum = hashlib.sha256()
        while chunk := response.read(1024 * 1024):
            if archive.tell() + len(chunk) > size:
                raise ValueError(f"Oversized archive for {relative}")

            checksum.update(chunk)
            archive.write(chunk)

        if archive.tell() != size or checksum.hexdigest() != sha:
            raise ValueError(f"Size or SHA256 mismatch for {relative}")

        archive.seek(0)
        return archive
    except BaseException:
        archive.close()
        raise


@contextlib.contextmanager
def package():
    with contextlib.ExitStack() as stack:
        token = _archives.set((stack, {}))
        try:
            yield
        finally:
            _archives.reset(token)


def get_archive(relative: str, sha: str, size: int):
    active = _archives.get()
    if active is None:
        return download(relative, sha, size)

    stack, archives = active
    if sha not in archives:
        archives[sha] = stack.enter_context(download(relative, sha, size))

    archive = archives[sha]
    archive.seek(0)

    return contextlib.nullcontext(archive)


def download(relative: str, sha: str, size: int):
    path = urllib.parse.quote(relative, safe="/+")
    connection = mirror()
    for delay in (1, 4, 0):
        try:
            connection.request("GET", "/debian/" + path, headers=HEADERS)
            with connection.getresponse() as response:
                if response.status == 200:
                    return copy_verified(response, relative, sha, size)

                connection.close()
                if response.status not in (408, 429, 500, 502, 503, 504):
                    break

                retry = response.getheader("Retry-After")
                if retry and delay:
                    if not retry.isdecimal() or int(retry) > 60:
                        break

                    delay = max(delay, int(retry))
        except (OSError, http.client.HTTPException, ValueError):
            connection.close()

        if delay:
            time.sleep(delay)

    request = urllib.request.Request(SNAPSHOT + path, headers=HEADERS)
    for attempt in range(2):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return copy_verified(response, relative, sha, size)
        except (OSError, http.client.HTTPException, ValueError) as error:
            if attempt or isinstance(error, urllib.error.HTTPError) and error.code < 500:
                raise

            time.sleep(5)
