"""Compare our published CPE section with NVD's, CPE by CPE, for one watcher run. Changes nothing.

    cd ~/workspace/dataset-security-cve5-enriched
    python3 <this folder>/compare_cpes.py <ours commit> <nvd commit>

The two commits are the watcher's "ours" and "NVD now" commits on an nvd-changes/<date> branch.
Only vulnerable matches count. A CPE is compared ignoring its version and target-software slots.

  NEW CPE        NVD lists a CPE we don't have          -> decide whether to add it
  RANGE DIFFERS  same CPE, different version ranges     -> decide which is right

Everything else (NVD has fewer CPEs than us, or the same ranges) is ignored: we never remove CPEs.
reconcile_view.py imports the helpers here.
"""
import json
import re
import subprocess
import sys
from collections import Counter

# NVD field -> the operator we write it as
BOUNDS = (
    ("versionStartIncluding", ">="),
    ("versionStartExcluding", ">"),
    ("versionEndExcluding", "<"),
    ("versionEndIncluding", "<="),
)


def split_cpe(criteria: str) -> list[str]:
    """Split a CPE on its colons, but not on escaped ones (\\:)."""
    return re.split(r"(?<!\\):", criteria)


def show(rev: str, path: str) -> list:
    """The record's cpeApplicability at a git commit."""
    out = subprocess.run(["git", "show", f"{rev}:{path}"], capture_output=True, text=True, check=True).stdout
    return json.loads(out)["containers"]["cna"].get("cpeApplicability") or []


def cpe_key(criteria: str) -> str:
    """A CPE with its version and target software blanked, so both sides line up."""
    parts = split_cpe(criteria)
    parts[5] = "*"
    if len(parts) > 10:
        parts[10] = "*"
    return ":".join(parts)


def same(version: str) -> str:
    """One spelling for versions that mean the same: drop NVD's trailing -0, and 19.2.0 -> 19.2."""
    version = version.removesuffix("-0")
    while re.search(r"\d\.0$", version) and version.count(".") > 1 or re.fullmatch(r"\d+\.\d+\.0", version):
        version = version[:-2]
    return version


def ranges(configs: list) -> dict[str, set]:
    """CPE -> set of ranges. Each range is a frozenset like {">=4.0.0", "<4.18.5"}."""
    out: dict[str, set] = {}
    for config in configs:
        for node in config["nodes"]:
            for m in node["cpeMatch"]:
                if not m["vulnerable"]:
                    continue

                r = {f"{op}{same(m[k])}" for k, op in BOUNDS if k in m}

                # No range fields: the version is pinned in the CPE itself.
                pinned = split_cpe(m["criteria"])[5]
                if not r and pinned not in ("*", "-"):
                    r = {f"={same(pinned)}"}

                r.discard(">=0")  # starting at 0 is the same as no start
                out.setdefault(cpe_key(m["criteria"]), set()).add(frozenset(r))
    return out


def covers(ours: str, nvd: str) -> bool:
    """True when our CPE is equal to or broader than NVD's in every slot.

    Our `*` matches anything. Our `-` matches only `-`.
    """
    a, b = split_cpe(ours), split_cpe(nvd)
    return len(a) == len(b) and all(x == y or x == "*" for x, y in zip(a, b))


def fold(ours: dict, nvd: dict) -> tuple[dict, list[str]]:
    """Move NVD CPEs that are a narrower spelling of exactly one of ours onto our key.

    Example: BIND's "-" and "supported_preview" editions under our "*". Their ranges are unioned,
    so they still get compared. Sideways CPEs (ours "-", NVD "supported_preview") and ones two of
    ours cover stay a NEW CPE. Returns the new NVD dict and a line per fold made.
    """
    out, folds = {}, []
    for cpe, rs in nvd.items():
        broader = [o for o in ours if o != cpe and covers(o, cpe)]
        if cpe in ours or len(broader) != 1:
            out.setdefault(cpe, set()).update(rs)
            continue
        out.setdefault(broader[0], set()).update(rs)
        folds.append(f"{':'.join(cpe.split(':')[3:])} -> {':'.join(broader[0].split(':')[3:])}")
    return out, folds


def fmt(rs: set) -> str:
    return " | ".join(sorted(", ".join(sorted(r)) or "all versions" for r in rs))


def demo() -> None:
    """Self-check. Runs on every use so a broken helper fails loudly."""

    def config(**match):
        return {"nodes": [{"cpeMatch": [{"vulnerable": True, **match}]}]}

    # Same range, different spelling: maven target software vs *, start 0, trailing -0.
    ours = ranges([config(criteria="cpe:2.3:a:apache:camel:*:*:*:*:*:maven:*:*", versionEndExcluding="4.18.5")])
    nvd = ranges([config(criteria="cpe:2.3:a:apache:camel:*:*:*:*:*:*:*:*",
                         versionStartIncluding="0", versionEndExcluding="4.18.5-0")])
    assert ours == nvd, (ours, nvd)

    versions = ("19.2.0", "19.2", "4.0.388", "3.0", "10.0.0", "1.1.1y")
    assert [same(v) for v in versions] == ["19.2", "19.2", "4.0.388", "3.0", "10.0", "1.1.1y"]

    # BIND: NVD splits our "*" into "-" and "supported_preview"; ranges are unioned and still compared.
    star, dash, prev = (f"cpe:2.3:a:isc:bind:*:*:*:*:{e}:*:*:*" for e in ("*", "-", "supported_preview"))
    ours = ranges([config(criteria=star, versionEndExcluding="9.18.1")])
    same_ranges = ranges([config(criteria=dash, versionEndExcluding="9.18.1"),
                          config(criteria=prev, versionEndExcluding="9.18.1")])
    assert fold(ours, same_ranges)[0] == ours

    new_range = ranges([config(criteria=dash, versionEndExcluding="9.18.1"),
                        config(criteria=prev, versionEndExcluding="9.20.9")])
    assert fold(ours, new_range)[0] != ours  # still RANGE DIFFERS, not hidden

    # Ours narrower ("-"): NVD's supported_preview is a real new CPE.
    assert prev in fold(ranges([config(criteria=dash, versionEndExcluding="1")]), same_ranges)[0]

    # A different product never folds.
    assert not covers(star, "cpe:2.3:a:isc:dhcp:*:*:*:*:-:*:*:*")


def main() -> None:
    demo()
    ours_rev, nvd_rev = sys.argv[1:3]
    paths = subprocess.run(["git", "diff", "--name-only", ours_rev, nvd_rev],
                           capture_output=True, text=True).stdout.split()

    counts, lines = Counter(), []
    for path in paths:
        cve = path.rsplit("/", 1)[-1].removesuffix(".json")
        ours = ranges(show(ours_rev, path))
        nvd, folds = fold(ours, ranges(show(nvd_rev, path)))

        for f in folds:
            lines.append(f"FOLDED         {cve}  {f}  (NVD narrower edition, ranges compared against ours)")
            counts["FOLDED"] += 1

        found = False
        for cpe, rs in sorted(nvd.items()):
            short = ":".join(cpe.split(":")[3:5])
            if cpe not in ours:
                lines.append(f"NEW CPE        {cve}  {short}  NVD: {fmt(rs)}")
                counts["NEW CPE"] += 1
                found = True
            elif rs != ours[cpe]:
                lines.append(f"RANGE DIFFERS  {cve}  {short}\n    ours: {fmt(ours[cpe])}\n    NVD:  {fmt(rs)}")
                counts["RANGE DIFFERS"] += 1
                found = True
        counts["records to look at" if found else "records with nothing to do"] += 1

    print("\n".join(lines))
    print(dict(counts))


if __name__ == "__main__":
    main()
