import collections
import functools
import hashlib
import json

from . import audit, population, study


PROJECTS = population.BASE / "projects.jsonl"
COMPANY = "corporation_led"
COMMUNITY = "community_foundation"
UNKNOWN = "unknown"
KDE = "https://kde.org/community/whatiskde/"
APACHE = "https://www.apache.org/foundation/how-it-works/"
ROCM = "https://rocm.docs.amd.com/en/docs-6.0.0/contribute/index.html"
AMD_RELEASE = "https://rocm.docs.amd.com/en/docs-7.2.3/about/license.html"

CATALOGS = {
    "KDE repositories": (
        "invent.kde.org/", "https://projects.kde.org/api/v1/projects",
        "8e6db0a91ea60cea96be0f9b967e6017e98e420ae128f43559752f8c9582bd43",
        "fc248e32c3386dc48609eb7f3413e53f327a4c6b0c2ddc4925d25ad2a3f7bcc3",
        {"pim/kmime", "jbbgameich/ktactilefeedback", "frameworks/kwayland", "sitter/plasma-gamemode"},
    ),
    "KDE applications": (
        "apps.kde.org/", "https://apps.kde.org/",
        "4b72895b36d14e4ffd8b6bfec94cfcd7bd16da5e3390c745d28f486b930c3164",
        "589948f48645e6fb9955f07f5df73e8ca56c4ccd2a70e6241625873ed1d92c99",
        {"en/dolphin_plugins", "ffmpegthumbs", "kamera", "kcron", "kup", "en/print-manager", "svgpart"},
    ),
}

RULES = {
    "Google Android": (
        COMPANY, "Google leads AOSP. Only platform projects are included. External mirrors are omitted.",
        ["https://source.android.com/docs/setup/about", "https://source.android.com/docs/setup/download/downloading"],
        "android.googlesource.com/platform/",
        "art build build/kati libcore system/extras system/tools/aidl system/tools/hidl tools/base build/soong",
    ),
    "Oracle MySQL": (
        COMPANY, "Oracle develops MySQL and its C++ and Python connectors.",
        ["https://www.mysql.com/about/", "https://dev.mysql.com/doc/connectors/en/connectors-apis.html"],
        "", "dev.mysql.com dev.mysql.com/doc/relnotes/connector-cpp/en/news-1-1.html dev.mysql.com/doc/connector-python/en/index.html",
    ),
    "Oracle VirtualBox": (
        COMPANY, "Oracle publishes the VirtualBox base package and controls product releases.",
        ["https://www.oracle.com/virtualization/virtualbox/",
         "https://www.oracle.com/virtualization/technologies/vm/downloads/virtualbox-downloads.html"],
        "", "virtualbox.org",
    ),
    "Microsoft ONNX Runtime": (
        COMPANY, "Microsoft identifies itself as maintainer of the standalone runtime.",
        ["https://learn.microsoft.com/en-us/windows/ai/new-windows-ml/migrate-to-windows-ml"],
        "", "github.com/microsoft/onnxruntime",
    ),
    "AMD LLVM fork": (
        COMPANY, "The ROCm repository identifies AMD as maintainer of this fork.",
        ["https://github.com/ROCm/llvm-project"], "", "github.com/rocm/llvm-project",
    ),
    "AMD ROCm": (
        COMPANY, "AMD documents its release process and identifies these upstream repositories as ROCm components.",
        [ROCM, "https://rocm.docs.amd.com/en/docs-6.2.4/about/license.html", AMD_RELEASE],
        "github.com/rocm/",
        "amdsmi hipcub hipfft hipfort hipify hiprand hipsolver hipsparse amdmigraphx miopen rccl rocalution "
        "rocblas rocdbgapi rocfft rocm-cmake clr rocprim rocr-runtime rocrand rocsparse rocthrust roctracer rpp",
    ),
    "AMD ROCm consolidated repositories": (
        COMPANY, "AMD releases ROCm. Its consolidated repositories identify the migrated libraries and system tools.",
        [ROCM, AMD_RELEASE, "https://github.com/ROCm/rocm-libraries", "https://github.com/ROCm/rocm-systems"],
        "github.com/rocm/", "rocm-libraries hipblas-common rocm-systems rocm-systems/tree/develop/projects/rocm-smi-lib",
    ),
    "NVIDIA CUDA": (
        COMPANY, "NVIDIA issues the CUDA Toolkit and lists its C++ Core Compute Libraries in the release manifest.",
        ["https://developer.nvidia.com/cuda-toolkit", "https://docs.nvidia.com/cuda/cuda-toolkit-release-notes/index.html"],
        "", "developer.nvidia.com/cuda-zone github.com/nvidia/cccl",
    ),
    "NVIDIA NCCL": (
        COMPANY, "NVIDIA issues the NCCL library and maintains the versioned release history.",
        ["https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/overview.html",
         "https://docs.nvidia.com/deeplearning/nccl/release-notes/index.html"],
        "", "github.com/nvidia/nccl",
    ),
    "GNU GCC": (
        COMMUNITY, "The GCC steering committee makes project decisions independently of employers.",
        ["https://gcc.gnu.org/steering.html"], "", "gcc.gnu.org",
    ),
    "LLVM": (
        COMMUNITY, "LLVM's review policy requires community consensus. The LLVM Foundation supports the project.",
        ["https://llvm.org/docs/CodeReview.html", "https://foundation.llvm.org/about/"], "", "llvm.org",
    ),
    "Apache": (
        COMMUNITY, "The ASF assigns project oversight to project management committees. Only named ASF projects qualify.",
        [APACHE, "https://projects.apache.org/json/foundation/projects.json", "https://lucene.apache.org/",
         "https://logging.apache.org/"],
        "", "activemq.apache.org arrow.apache.org avro.apache.org poi.apache.org qpid.apache.org/proton "
        "subversion.apache.org thrift.apache.org zookeeper.apache.org lucene.apache.org "
        "logging.apache.org/log4cxx/index.html logging.apache.org/log4net",
    ),
    "GNOME": (
        COMMUNITY, "GNOME manages project permissions within its GNOME group. Personal and World namespaces are excluded.",
        ["https://www.gnome.org/about/", "https://handbook.gnome.org/infrastructure/gitlab.html"],
        "gitlab.gnome.org/GNOME/",
        "gjs/-/blob/master/doc/README.md glib gnome-nibbles/-/wikis/home gnome-sudoku/-/wikis/home "
        "gnome-terminal/-/wikis/home gnote/-/wikis/Gnote gthumb gtksourceview",
    ),
    "LibreOffice": (
        COMMUNITY, "The Document Foundation describes LibreOffice as its community-driven project.",
        ["https://www.libreoffice.org/about-us/who-are-we/"], "", "libreoffice.org",
    ),
    "Rust": (
        COMMUNITY, "Rust's teams and leadership council govern the project.",
        ["https://rust-lang.org/governance/"], "", "rust-lang.org",
    ),
}


@functools.cache
def evidence():
    rows = list(population.lines(PROJECTS))
    matches = {}
    rules = {}
    for group, (prefix, url, digest, frozen, absent) in CATALOGS.items():
        pairs = sorted((r["package"], r["homepage"]) for r in rows
                       if r["homepage"].startswith(prefix) and r["homepage"][len(prefix):] not in absent)
        if hashlib.sha256(json.dumps(pairs).encode()).hexdigest() != frozen:
            raise ValueError(f"Recheck Debian homepage intersection with {url}")

        rules[group] = {
            "category": COMMUNITY, "sources": [KDE, url], "catalog_sha256": digest, "intersection_sha256": frozen,
            "basis": "KDE community projects. The homepage path matched the official project list or application links on 2026-12-13. Application paths omit a leading en/ for comparison.",
        }

        matches.update(dict.fromkeys(pairs, group))

    for group, (category, basis, urls, prefix, paths) in RULES.items():
        sites = {prefix + path for path in paths.split()}
        rules[group] = {"category": category, "basis": basis, "sources": urls, "homepages": sorted(sites)}

        for row in rows:
            package, site = row["package"], row["homepage"]
            if site not in sites:
                continue

            if group == "GNU GCC" and package not in {f"main/gcc-{v}" for v in (*range(11, 17), "snapshot")}:
                continue

            matches[package, site] = group

    return rules, matches


def classify(projects):
    rules, matches = evidence()
    labels = {}
    for row in projects:
        group = matches.get((row["package"], row["homepage"]))
        labels[row["package"]] = rules[group]["category"] if group else UNKNOWN

    return labels


def main():
    rows = list(population.lines(PROJECTS))
    rules, matches = evidence()
    labels = classify(rows)
    measurements = {
        "as_of": "2026-12-13", "projects_sha256": study.digest(PROJECTS),
        "unit": "One selected source version per Debian component and package",
        "criterion": "Documented upstream leadership, maintenance or product release responsibility. Exact normalized Debian Homepage matches in the listed subset only.",
        "limits": "Purposive subset. These labels do not establish ownership, contributor employment or proprietary development practice. Unknown includes unexamined projects.",
        "gcc_scope": "Only gcc-11 through gcc-16 and gcc-snapshot count. Documentation and cross-toolchain packages are excluded.",
        "rules": rules, "packages": labels, "counts": collections.Counter(labels.values()),
        "matches": {name: {"rule": group, "homepage": "https://" + homepage} for (name, homepage), group in matches.items()},
    }

    audit.save(population.BASE / "stewards.json", json.dumps(measurements, sort_keys=True, indent=2).encode())
    return measurements


if __name__ == "__main__":
    print(json.dumps(main()["counts"], indent=2))
