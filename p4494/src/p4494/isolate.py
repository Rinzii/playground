import functools
import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path


def xcrun(*args):
    return subprocess.check_output(["xcrun", *args], text=True).strip()


@functools.cache
def container_tools(system):
    directories = ["bin", "usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"]
    for prefix in ("usr", "usr/local"):
        directories.extend([prefix + "/lib/docker/cli-plugins", prefix + "/libexec/docker/cli-plugins"])

    paths = {path.resolve() for folder in (system / name for name in directories)
             for path in (*folder.glob("docker*"), folder / "podman") if path.is_file()}

    return sorted(Path("/") / path.relative_to(system) for path in paths if path.is_relative_to(system / "usr"))


def setup(root, compiler, plugin):
    launcher = "sandbox-exec" if sys.platform == "darwin" else "bwrap"
    executable = shutil.which(launcher)
    if not executable:
        raise FileNotFoundError(launcher)

    executable = str(Path(executable).resolve(strict=True))
    build = Path(compiler).resolve().parents[1]
    env = dict(HOME=str(root), TMPDIR=str(root), LANG="C", LC_ALL="C", PATH="/usr/bin:/bin:/usr/local/bin",
               P4494_ROOT=str(root), P4494_OBSERVE=str(root / "obs"), CC=str(build / "bin/clang"),
               CXX=str(root / "cxx"), CMAKE_BUILD_PARALLEL_LEVEL="2", MAKEFLAGS="-j2")
    if sys.platform == "darwin":
        env["SDKROOT"] = xcrun("--show-sdk-path")
        bins = [str(Path(xcrun("-f", name)).parent) for name in ("ld", "make")]
        tools = [str(Path(shutil.which(tool)).parent) for tool in ("cmake", "meson", "ninja", "sh") if shutil.which(tool)]
        env["PATH"] = os.pathsep.join([*bins, *tools, os.defpath])
        developer = Path(bins[1]).parents[1]
        env["DEVELOPER_DIR"] = str(developer)
        reads = [build, build.with_name(build.name + "-host") / "lib", plugin, developer,
                 *(Path(path).parent for path in tools if Path(path).parent != Path("/"))]
        if developer.parent.name == "Contents":
            reads.append(developer.parent)

        extra = " ".join(f"(subpath {json.dumps(str(path.resolve()))})" for path in reads if path.exists())
        policy = f"""(version 1)
(deny default)
(allow file-map-executable system-info process-fork process-exec process-info* sysctl-read file-read-metadata ipc-posix-shm*)
(allow signal (target self))
(allow file-read* (literal "/") (subpath "/private/preboot") (subpath "/private/var/run")
    (subpath "/usr") (subpath "/bin") (subpath "/sbin") (subpath "/System") (subpath "/Library/Developer")
    (subpath "/Library/Apple") (subpath "/private/etc") (subpath "/private/var/db") (subpath "/dev")
    (subpath "/private/var/select") (literal "/Library/Preferences/com.apple.dt.Xcode.plist") {extra})
(allow file-read* file-write* (subpath (param "ROOT")) (literal "/dev/null"))
(deny process-exec (regex #"/(docker[^/]*|com[.]docker[^/]*|git|ssh|curl|osascript|open|podman)$"))"""
        return [executable, "-D", "ROOT=" + str(root), "-p", policy], env

    system = Path(os.environ.get("P4494_SYSROOT", "/")).resolve(strict=True)
    user = "builder" if os.getuid() else "root"
    env.update(CC="/usr/bin/gcc", LANG="C.UTF-8", LC_ALL="C.UTF-8", SHELL="/bin/sh", USER=user, LOGNAME=user,
               DEB_BUILD_OPTIONS="parallel=2", XDG_RUNTIME_DIR="/run/user/" + str(os.getuid()),
               PATH="/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin")
    if not all((system / "usr/bin" / tool).is_file() for tool in ("xvfb-run", "Xvfb", "xauth")):
        env["QT_QPA_PLATFORM"] = "offscreen"

    if (system / "usr/local/include/p4494/omp.h").is_file():
        env.update(CPLUS_INCLUDE_PATH="/usr/local/include/p4494", LIBRARY_PATH="/usr/local/lib")

    command = [executable, "--unshare-all", "--die-with-parent", "--dev", "/dev", "--proc", "/proc",
               "--tmpfs", "/tmp", "--tmpfs", "/var/tmp", "--tmpfs", "/run", "--symlink", "/run", "/var/run",
               "--perms", "0700", "--dir", env["XDG_RUNTIME_DIR"]]
    config = ("etc/alternatives", "etc/ld.so.cache") if system == Path("/") else ("etc", "var/lib")
    for name in ("usr", "bin", "sbin", "lib", "lib64", *config):
        path = system / name
        if path.is_symlink():
            command.extend(["--symlink", os.readlink(path), "/" + name])
        elif path.exists():
            command.extend(["--ro-bind", str(path), "/" + name])

    for path in (build, build.with_name(build.name + "-host") / "lib", Path(plugin)):
        if path.exists():
            command.extend(["--ro-bind", str(path), str(path)])

    for path in container_tools(system):
        command.extend(["--ro-bind", "/dev/null", str(path)])

    return [*command, "--bind", str(root), str(root)], env


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))


def execute(sandbox, cwd, command, timeout, content=b""):
    prefix, env = sandbox
    if sys.platform == "darwin":
        return run(prefix, env, cwd, command, timeout, content)

    system = Path(os.environ.get("P4494_SYSROOT", "/")).resolve(strict=True)
    with tempfile.TemporaryDirectory() as folder:
        prefix = list(prefix)
        for name, number, tail in (("passwd", os.getuid(), f"{os.getgid()}::{env['HOME']}:/bin/sh"),
                                   ("group", os.getgid(), "")):
            path = Path(folder) / name
            records = (system / "etc" / name).read_bytes().splitlines() if system != Path("/") else []
            account = f"{env['USER']}:x:{number}:{tail}".encode()
            kept = [line for line in records if line.split(b":", 3)[2:3] != [str(number).encode()]
                    and not line.startswith(env["USER"].encode() + b":")]
            path.write_bytes(b"\n".join([account, *kept]) + b"\n")
            prefix.extend(["--ro-bind", str(path), "/etc/" + name])

        prefix.extend(["--chdir", os.path.abspath(cwd), "--"])
        if "QT_QPA_PLATFORM" not in env and command[0] != "patch":
            prefix.extend(["/usr/bin/xvfb-run", "-a"])

        return run(prefix, env, cwd, command, timeout, content)


def run(prefix, env, cwd, command, timeout, content):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.Popen([*prefix, *command], cwd=cwd, env=env, start_new_session=True,
                                stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, preexec_fn=limits)
        try:
            proc.communicate(content, timeout)
            status = proc.returncode
        except subprocess.TimeoutExpired:
            status = "timeout"
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

            proc.wait()

        length = log.tell()
        log.seek(max(0, length - (2 << 20)))

        return status, log.read().decode(errors="replace").replace(env["P4494_ROOT"], ".")


def preflight(compiler, plugin):
    if sys.platform != "linux":
        return

    driver = os.path.abspath(shutil.which(compiler) or compiler)
    checks = """
network=$(readlink /proc/self/ns/net)
test "$network" != "$1"
test "$PWD" = "$TMPDIR/src"
test ! -e "$TMPDIR/../outside"
test ! -e /var/run/docker.sock
test ! -x /usr/bin/docker
test "$CC" = /usr/bin/gcc
test "$(id -un)" = "$USER"
test "$(id -gn)" = "$USER"
test -n "${DISPLAY:-${QT_QPA_PLATFORM:-}}"
test -w /var/tmp
test -w "$XDG_RUNTIME_DIR"
test "$(stat -c %a "$XDG_RUNTIME_DIR")" = 700
for tool in "$CC" cmake ctest meson ninja make autoreconf patch pkg-config
do
    "$tool" --version </dev/null
done
if test -n "${CPLUS_INCLUDE_PATH:-}"; then
    echo '#include <omp.h>' | "$2" -fopenmp -x c++ - -shared -fPIC -o probe.so
fi
"$2" -std=c++26 "-fplugin=$3" -x c++ - -o probe
./probe
"""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve() / "job"
        (root.parent / "outside").mkdir()
        (root / "src").mkdir(parents=True)
        (root / "obs").mkdir()
        sandbox = setup(root, driver, plugin)
        command = ["/bin/sh", "-exc", checks, "sh", os.readlink("/proc/self/ns/net"), driver, str(plugin)]
        source = b"#include <vector>\nint main() { return std::vector<int>{}.size(); }\n"
        status, log = execute(sandbox, root / "src", command, 60, source)
        if status or not any((root / "obs").glob("tu-*.json")):
            raise RuntimeError(f"Build sandbox preflight failed ({status})\n{log}")
