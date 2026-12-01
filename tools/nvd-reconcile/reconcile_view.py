"""Write the reconcile report for one watcher run: what NVD changed, a suggested call, and the evidence.

    cd ~/workspace/dataset-security-cve5-enriched
    python3 <this folder>/reconcile_view.py <ours commit> <nvd commit> > <this folder>/reports/reconcile-<date>.toml

Changes nothing. Records where NVD agrees with us, or only lists fewer CPEs, are left out (we never
remove CPEs). Evidence is all local: the CNA's record (cvelist), GHSA (github-advisory-database),
and git history.
"""
import glob
import json
import os
import re
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from compare_cpes import demo, fold, ranges, show  # noqa: E402

TMP = os.path.expanduser("~/workspace/vulnerability-data-tools/nvd/.tmp")

# Vendors that repackage other people's software. A new CPE from them is almost always a SKIP.
# ponytail: hand-kept list; add vendors as runs show them
DOWNSTREAM = {"netapp", "debian", "redhat", "fedoraproject", "canonical", "siemens", "suse", "opensuse", "oracle",
              "apple", "microsoft", "juniper", "hp", "dell", "ibm", "broadcom_fabric"}

# Words in a CNA description that usually mean "this sentence gives the versions".
VERSION_WORDS = re.compile(r"\b(before|through|prior to|up to|fixed in|earlier|affects)\b", re.I)


# ── formatting ───────────────────────────────────────────────────────────────────────────────────


def fmt(r: frozenset) -> str:
    """One range as text, start first: ">=1.0, <2.0"."""
    order = {">": 0, "=": 1, "<": 2}
    return ", ".join(sorted(r, key=lambda x: order[x[0]])) or "all versions"


def toml_list(rs: set) -> str:
    return "[ " + ",  ".join(f'"{fmt(r)}"' for r in sorted(rs, key=fmt)) + " ]"


def short(cpe: str) -> str:
    """vendor:product"""
    return ":".join(cpe.split(":")[3:5]).replace("\\", "")


def ends(rs: set) -> set:
    """Every end bound (<x, <=x, =x) across these ranges."""
    return {x for r in rs for x in r if x[0] == "<" or x[0] == "="}


# ── suggestions ──────────────────────────────────────────────────────────────────────────────────


def case_range(ours: set, nvd: set) -> tuple[str, str]:
    """Why a CPE's ranges differ, and what to do about it."""

    def strip_pre(rs):
        return {frozenset(re.sub(r"-(alpha|beta|rc)[.\d]*$", "", x) for x in r) for r in rs}

    if len(nvd) > len(ours) and max(map(fmt, ours)).split(", ")[-1] in ends(nvd):
        return "NVD splits a release line we merged", "TAKE NVD"

    ours_has_pre = any(re.search(r"-(alpha|beta|rc)", x) for r in ours for x in r)
    if strip_pre(ours) >= strip_pre(nvd) and ours != nvd and ours_has_pre:
        return "NVD drops our prerelease starts", "KEEP OURS"

    lte = {x[2:] for r in ours for x in r if x.startswith("<=")}
    pins = {x[1:] for r in nvd for x in r if x.startswith("=")}
    if lte or pins:
        return "end written differently (<=last vs <fix, or a pinned release)", "PROBABLY SAME, glance"

    return "different versions", "DECIDE"


def case_new(cpe: str, ours: dict) -> tuple[str, str]:
    """Why NVD has a CPE we don't, and what to do about it."""
    vendor, product = cpe.split(":")[3:5]
    our_products = {c.split(":")[4] for c in ours}

    if vendor in DOWNSTREAM:
        return "downstream / appliance vendor", "SKIP"
    if any(p != product and product in p for p in our_products):
        return "generic CPE where we have artifact CPEs", "SKIP"
    if any(p.startswith(product) or product.startswith(p) for p in our_products):
        return "same product under a new name (rename?)", "ADD"
    return "CPE we have never used", "DECIDE"


# ── evidence ─────────────────────────────────────────────────────────────────────────────────────


def cna_evidence(cve: str) -> tuple[str, list]:
    """The CNA's version sentence and its first few affected ranges, from cvelist."""
    year = cve.split("-")[1]
    files = glob.glob(f"{TMP}/cvelist-v5/cves/{year}/*/{cve}.json")
    if not files:
        return "", []

    cna = json.load(open(files[0]))["containers"]["cna"]
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    sentence = next((s for s in re.split(r"(?<=\.)\s+", desc) if VERSION_WORDS.search(s)), "")

    versions = []
    for a in cna.get("affected", []):
        for v in a.get("versions", []):
            if v.get("status") != "affected":
                continue
            if "lessThan" in v:
                end = f", <{v['lessThan']}"
            elif "lessThanOrEqual" in v:
                end = f", <={v['lessThanOrEqual']}"
            else:
                end = ""
            start = v.get("version", "?")
            if start[:1] not in "<>=":  # GitHub's CNA writes the whole range in `version`
                start = f">={start}"
            versions.append(f"{a.get('product', '?')} {start}{end}")

    return sentence.strip()[:220], versions[:6]


def ghsa_index(cves: list) -> dict[str, list]:
    """CVE -> GHSA ranges, from the github-advisory-database checkout (one git grep for all CVEs)."""
    repo = f"{TMP}/github-advisory-database"
    patterns = [x for c in cves for x in ("-e", f'"{c}"')]
    args = ["git", "-C", repo, "grep", "-l", "-F", *patterns, "--", "advisories/github-reviewed"]

    out = {}
    for path in subprocess.run(args, capture_output=True, text=True).stdout.split():
        adv = json.load(open(os.path.join(repo, path)))
        for cve in set(adv.get("aliases", [])) & set(cves):
            for a in adv.get("affected", []):
                for r in a.get("ranges", []):
                    ev = {k: v for e in r.get("events", []) for k, v in e.items()}
                    lo = ev.get("introduced", "0")
                    if "fixed" in ev:
                        hi = f", <{ev['fixed']}"
                    elif "last_affected" in ev:
                        hi = f", <={ev['last_affected']}"
                    else:
                        hi = ""
                    out.setdefault(cve, []).append(f"{a['package']['name']} >={lo}{hi}  ({adv['id']})")
    return out


# ── the report ───────────────────────────────────────────────────────────────────────────────────


def record_block(cve: str, path: str, ours: dict, items: list, ghsa: dict, tally: Counter) -> str:
    """One CVE's block: [ours], [nvd] (one line per CPE to act on), [evidence]."""
    sentence, cna_versions = cna_evidence(cve)

    # One line per vendor:product. CPEs that only differ in slots we don't show (editions, updates) share a line.
    mine, theirs = {}, {}
    for cpe, rs in ours.items():
        mine.setdefault(short(cpe), set()).update(rs)
    for kind, cpe, rs, case, suggest in items:
        t = theirs.setdefault(short(cpe), {"rs": set(), "kind": kind, "case": case, "suggest": suggest})
        t["rs"].update(rs)

    width = min(max(len(c) for c in [*mine, *theirs]) + 2, 40)  # ponytail: long names just push their line out

    out = [f"# ─── {cve} {'─' * max(3, 66 - len(cve))}", "", "[ours]"]
    out += [f"{json.dumps(c):<{width}} = {toml_list(rs)}" for c, rs in sorted(mine.items())]

    out += ["", "[nvd]  # only CPEs NVD added or ranges NVD changed"]
    for c, t in sorted(theirs.items()):
        tally[t["suggest"]] += 1
        out.append(f'{json.dumps(c):<{width}} = {{ affected = {toml_list(t["rs"])}, change = "{t["kind"]}", '
                   f'suggest = "{t["suggest"]}" }}  # {t["case"]}')

    out += ["", "[evidence]",
            f"cna_says = {json.dumps(sentence)}",
            f"cna      = {json.dumps(cna_versions)}",
            f"ghsa     = {json.dumps(ghsa.get(cve, []))}",
            f'record   = "{path}"',
            f'nvd      = "https://nvd.nist.gov/vuln/detail/{cve}"', ""]
    return "\n".join(out)


def main() -> None:
    demo()
    ours_rev, nvd_rev = sys.argv[1:3]
    paths = subprocess.run(["git", "diff", "--name-only", ours_rev, nvd_rev],
                           capture_output=True, text=True).stdout.split()

    # Find the CPEs worth a card in each record NVD changed.
    quiet, todo, folded = 0, [], []
    for path in paths:
        cve = path.rsplit("/", 1)[-1].removesuffix(".json")
        ours = ranges(show(ours_rev, path))
        nvd, folds = fold(ours, ranges(show(nvd_rev, path)))
        folded += [f"#   {cve}  {f}" for f in folds]

        items = []
        for cpe, rs in sorted(nvd.items()):
            if cpe not in ours:
                items.append(("new", cpe, rs, *case_new(cpe, ours)))
            elif rs != ours[cpe]:
                items.append(("range", cpe, rs, *case_range(ours[cpe], rs)))

        if items:
            todo.append((cve, path, ours, items))
        else:
            quiet += 1

    # Write one block per record, then a summary on top.
    ghsa = ghsa_index([c for c, *_ in todo])
    tally = Counter()
    blocks = [record_block(cve, path, ours, items, ghsa, tally) for cve, path, ours, items in todo]

    head = [f"# reconciliation dry run: {ours_rev}..{nvd_rev}",
            f"# {len(paths)} records NVD changed, {quiet} agree with us (hidden), {len(todo)} below",
            "# suggestions: " + ", ".join(f"{k} {v}" for k, v in tally.most_common()),
            f"# {len(folded)} NVD CPEs are a narrower edition of one of ours; their ranges were compared against ours:",
            *folded, ""]
    print("\n".join(head + blocks))


if __name__ == "__main__":
    main()
