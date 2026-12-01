"""Watch NVD for changes to the CPE section of CVEs we curated.

    cd ~/workspace/dataset-security-cve5-enriched
    git switch -c nvd-changes/$(date +%m-%d-%Y) origin/main
    python3 <this folder>/nvd_digests.py

For every CVE in nvd-data-overrides, fingerprint NVD's `configurations` and compare it with the
fingerprint saved last run (nvd-digests.txt, next to this script). When it changed in a way that
matters for matching, commit two snapshots to the enriched checkout: "ours", then "NVD now".
"""
import glob
import hashlib
import json
import os
import sqlite3
import subprocess

TMP = os.path.expanduser("~/workspace/vulnerability-data-tools/nvd/.tmp")
NVD_DB = os.environ.get("NVD_DB", f"{TMP}/nvd-input.db")
OVERRIDES_REPO = os.environ.get("OVERRIDES_REPO", f"{TMP}/nvd-data-overrides")
ENRICHED_REPO = os.environ.get("ENRICHED_REPO", os.path.expanduser("~/workspace/dataset-security-cve5-enriched"))

# One "<cve_id> <digest>" per line. This is the baseline, so it must stay next to this script.
STATE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nvd-digests.txt")


# ── comparing configurations ─────────────────────────────────────────────────────────────────────


def normalize(configs: list) -> str:
    """Configurations as stable JSON text, ready to fingerprint or compare."""
    # matchCriteriaId is an id NVD and the overrides each make up, so it always differs
    for config in configs:
        for node in config["nodes"]:
            for match in node["cpeMatch"]:
                match.pop("matchCriteriaId", None)
    return json.dumps(configs, sort_keys=True, indent=1)


def matching_view(configs: str) -> list:
    """Only what Grype matches on: vulnerable entries, with NVD's trailing -0 dropped from versions."""
    view = []
    for config in json.loads(configs):
        for node in config["nodes"]:
            for match in node["cpeMatch"]:
                if not match["vulnerable"]:
                    continue
                view.append({k: v.removesuffix("-0") if k.startswith("version") else v for k, v in match.items()})
    return view


def same_for_matching(ours: str, nvd: str) -> bool:
    """True when ours and NVD's would match the same packages."""
    ours_view, nvd_view = matching_view(ours), matching_view(nvd)
    if len(ours_view) != len(nvd_view):
        return False

    for our_match, nvd_match in zip(ours_view, nvd_view):
        our_cpe = our_match["criteria"].split(":")
        nvd_cpe = nvd_match["criteria"].split(":")
        if nvd_cpe[10] == "*":
            our_cpe[10] = "*"  # NVD's * target software is only less strict than our ecosystem pin
        if {**our_match, "criteria": ":".join(our_cpe)} != nvd_match:
            return False
    return True


# ── reading and writing ──────────────────────────────────────────────────────────────────────────


def enriched_path(cve_id: str) -> str:
    _, year, number = cve_id.split("-")
    return os.path.join(ENRICHED_REPO, "data", year, str(int(number) // 1000), f"{cve_id}.json")


def nvd_configs(db: sqlite3.Connection, cve_id: str) -> str | None:
    """NVD's configurations for a CVE from nvd-input.db, normalized. None if NVD doesn't have it."""
    row = db.execute("select record from results where id = ?", (f"{cve_id.split('-')[1]}/{cve_id.lower()}",)).fetchone()
    if not row:
        return None
    return normalize(json.loads(row[0])["item"]["cve"].get("configurations", []))


def write_cpe_applicability(changes: list, which: int, message: str) -> None:
    """Write side `which` (1 = ours, 2 = NVD) of every change into its record, then commit."""
    for change in changes:
        path = change[0]
        with open(path) as f:
            record = json.load(f)
        record["containers"]["cna"]["cpeApplicability"] = json.loads(change[which])
        with open(path, "w") as f:
            json.dump(record, f, indent=2, ensure_ascii=False)
    subprocess.check_call(["git", "-C", ENRICHED_REPO, "commit", "-q", "-s", "-am", message])


def main() -> None:
    # Load last run's fingerprints.
    state = {}
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE) as f:
            state = dict(line.split() for line in f)

    db = sqlite3.connect(NVD_DB)
    changes = []  # (enriched record path, ours, NVD)

    for path in sorted(glob.glob(os.path.join(OVERRIDES_REPO, "data", "*", "*.json"))):
        cve_id = os.path.basename(path).removesuffix(".json")
        nvd = nvd_configs(db, cve_id)
        if nvd is None:
            continue

        digest = hashlib.sha256(nvd.encode()).hexdigest()
        old = state.get(cve_id)
        if old and old != digest:
            # NVD changed since last run. Keep it only if it matters for matching and we have a record.
            with open(path) as f:
                ours = normalize(json.load(f)["cve"].get("configurations", []))
            if not same_for_matching(ours, nvd) and os.path.exists(enriched_path(cve_id)):
                changes.append((enriched_path(cve_id), ours, nvd))
        state[cve_id] = digest

    # Save the new fingerprints.
    with open(STATE_FILE, "w") as f:
        f.writelines(f"{cve_id} {digest}\n" for cve_id, digest in sorted(state.items()))

    if changes:
        # two commits, so the second one's diff is exactly ours vs NVD
        write_cpe_applicability(changes, 1, "cpeApplicability generated from nvd-data-overrides (ours)")
        write_cpe_applicability(changes, 2, "cpeApplicability as NVD has it now")
    print(f"{len(changes)} changed records")


if __name__ == "__main__":
    main()
