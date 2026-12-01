"""Run the converter over one watcher run and sort the records into: no real change, range changed, needs a human.

    cd ~/workspace/dataset-security-cve5-enriched
    python3 <this folder>/rerun_watcher.py <ours commit> <nvd commit>

The two commits are the watcher's "ours" and "NVD now" commits on an nvd-changes/<date> branch.
Changes nothing; it only counts.
"""
import copy
import json
import os
import subprocess
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nvd_to_cve5 import SKIPPED_SCHEMES, apply_nvd, key, nvd_style, to_version  # noqa: E402


def show(rev: str, path: str) -> dict:
    """The whole record at a git commit."""
    out = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def renderable(entry: dict) -> list[dict]:
    """The versions render turns into CPEs."""
    return [v for v in entry.get("versions", []) if v.get("versionType") not in SKIPPED_SCHEMES]


def ranges(affected: list[dict]) -> list:
    """Each NVD-style entry's ranges, comparable across two copies of the record."""
    return [sorted(tuple(map(str, key(v))) for v in renderable(e)) for e in affected if nvd_style(e)]


def fill_cpes(affected: list[dict], ours: list) -> int:
    """Give entries with no `cpes` the CPEs we publish whose ranges are theirs (what render made from them).

    Returns how many entries were filled.
    """
    by_cpe: dict[str, set] = {}
    for c in ours:
        for node in c["nodes"]:
            for m in node["cpeMatch"]:
                if m["vulnerable"]:
                    by_cpe.setdefault(m["criteria"], set()).add(key(to_version(m)))

    filled = 0
    for e in affected:
        mine = {key(v) for v in renderable(e)}
        cpes = [c for c, ks in by_cpe.items() if mine and ks <= mine]
        if not e.get("cpes") and cpes:
            e["cpes"] = cpes
            filled += 1
    return filled


def main() -> None:
    ours_rev, nvd_rev = sys.argv[1:3]
    paths = subprocess.run(["git", "diff", "--name-only", ours_rev, nvd_rev],
                           capture_output=True, text=True).stdout.split()

    groups, filled = defaultdict(list), []
    for path in paths:
        cve = path.rsplit("/", 1)[-1].removesuffix(".json")
        cna = show(ours_rev, path)["containers"]["cna"]
        ours = cna.get("cpeApplicability", [])
        nvd = show(nvd_rev, path)["containers"]["cna"].get("cpeApplicability", [])

        if fill_cpes(cna["affected"], ours):
            filled.append(cve)  # filled before the copy, so "range changed" compares like with like

        after = copy.deepcopy(cna["affected"])
        problems = apply_nvd(after, nvd)
        if problems:
            groups["needs a human"].append((cve, problems))
        elif ranges(after) != ranges(cna["affected"]):
            groups["range changed"].append((cve, []))
        else:
            groups["no real change"].append((cve, []))

    print(f"cpes filled from what we publish: {len(filled)}")
    for name in ("no real change", "range changed", "needs a human"):
        print(f"{name}: {len(groups[name])}")
    for cve, _ in groups["range changed"]:
        print(f"  RANGE  {cve}")
    for cve, problems in groups["needs a human"]:
        more = f" (+{len(problems) - 1} more)" if len(problems) > 1 else ""
        print(f"  CHECK  {cve}: {problems[0]}{more}")


if __name__ == "__main__":
    main()
