import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import study


def build(compiler, name="observe"):
    if name == "observe" and (override := os.environ.get("P4494_PLUGIN")):
        return Path(override).expanduser().resolve(strict=True)

    driver = Path(shutil.which(compiler) or compiler).resolve(strict=True)
    config = driver.with_name("llvm-config")
    source = Path(__file__).with_name(name + ".cpp")
    directory = study.ROOT / "observer"
    target = directory / f"{name}-{study.digest(driver)[:16]}-{study.digest(source)[:16]}.so"
    if target.is_file():
        return target

    flags = shlex.split(subprocess.check_output([config, "--quote-paths", "--cxxflags"], text=True))
    includes = [Path(flag[2:]) for flag in flags if flag.startswith("-I")]
    for path in includes:
        if path.parts[-2:] == ("llvm", "include"):
            flags.extend(["-I", path.parents[1] / "clang" / "include"])

    generated = driver.parents[1] / "tools" / "clang" / "include"
    if generated.is_dir():
        flags.extend(["-I", generated])

    if sys.platform == "darwin":
        sdk = os.environ.get("SDKROOT") or subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
        flags.extend(["-isysroot", sdk, "-bundle", "-undefined", "dynamic_lookup"])
    else:
        flags.append("-shared")

    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as folder:
        plugin = Path(folder) / target.name
        subprocess.run([driver, "--driver-mode=g++", *flags, "-O2", "-fPIC", source, "-o", plugin], check=True)
        plugin.rename(target)

    return target
