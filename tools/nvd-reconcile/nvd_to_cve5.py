"""Write NVD-format CPE configurations back into a CVE5 record's `affected` entries.

This is the exact inverse of collider's construct_cpe_applicability_statement
(security-data-collider providers/cve5/enriched/cpe.py). There, each `affected` entry owns a
`cpes` list, and each of its `versions` becomes one cpeMatch per CPE. Here we go the other way.

    python3 nvd_to_cve5.py <enriched CVE-*.json> <nvd configurations .json>

Rewrites the record in place and prints anything it could not place.
"""
import json
import re
import sys

# Platform-only CPEs NVD adds as "running on" context. They become `platforms`, not affected CPEs.
PLATFORMS = {
    "cpe:2.3:o:google:android:-:*:*:*:*:*:*:*": "android",
    "cpe:2.3:o:apple:iphone_os:-:*:*:*:*:*:*:*": "ios",
    "cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*": "macos",
    "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*": "windows",
    "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*": "linux",
    "cpe:2.3:o:gentoo:linux:-:*:*:*:*:*:*:*": "gentoo",
    "cpe:2.3:o:debian:debian_linux:-:*:*:*:*:*:*:*": "debian",
}

# Render never turns these version types into CPEs, so we leave them alone.
SKIPPED_SCHEMES = {"date", "git"}


# ── CPE helpers ──────────────────────────────────────────────────────────────────────────────────


def split_cpe(criteria: str) -> list[str]:
    """Split a CPE on its colons, but not on escaped ones (\\:)."""
    return re.split(r"(?<!\\):", criteria)


def unescape(v: str) -> str:
    """NVD escapes a few characters in CPE versions; put them back."""
    for ch in "()+#":
        v = v.replace("\\" + ch, ch)
    return v


def any_version(criteria: str) -> str:
    """Match key for a CPE: ignore the version and the target software.

    Ours often says `python` in target software where NVD says `*`.
    """
    parts = split_cpe(criteria)
    if len(parts) < 6:
        return criteria  # malformed CPE, compare it as-is

    parts[5] = "*"
    if len(parts) > 10:
        parts[10] = "*"
    return ":".join(parts)


def covers(ours: str, nvd: str) -> bool:
    """True when our CPE is equal to or broader than NVD's in every slot.

    Our `*` matches anything. Our `-` matches only `-`.
    """
    a, b = split_cpe(ours), split_cpe(nvd)
    return len(a) == len(b) and all(x == y or x == "*" for x, y in zip(a, b))


# ── versions ─────────────────────────────────────────────────────────────────────────────────────


def to_version(m: dict) -> dict:
    """Turn one NVD cpeMatch into one CVE5 `versions` entry."""
    v = {"status": "affected" if m["vulnerable"] else "unaffected"}

    parts = split_cpe(m["criteria"])
    pinned = parts[5] if len(parts) > 5 else "*"
    ranged = [k for k in m if k.startswith("version")]

    # A single exact version, written in the CPE itself.
    if pinned not in ("*", "-") and not ranged:
        v["version"] = unescape(pinned)
        return v

    # A range: start (default 0) and an optional end.
    v["version"] = unescape(m.get("versionStartIncluding", "0"))
    if "versionEndExcluding" in m:
        v["lessThan"] = m["versionEndExcluding"]
    elif "versionEndIncluding" in m:
        v["lessThanOrEqual"] = m["versionEndIncluding"]
    return v


def key(v: dict) -> tuple:
    """What a `versions` entry means once rendered, so two spellings of one range compare equal."""

    def bound(k):
        # render drops a "*" bound, so treat it as no bound
        return None if v.get(k) == "*" else v.get(k)

    # "unknown" and "unaffected" both render as vulnerable:false
    status = "unaffected" if v.get("status") == "unknown" else v.get("status")
    return (v.get("version"), bound("lessThan"), bound("lessThanOrEqual"), status)


def nvd_style(entry: dict) -> bool:
    """True when NVD could have produced this entry: it has renderable versions and a CPE 2.3.

    Old cpe:/ URIs (Red Hat's entries) never come back from NVD.
    """
    renderable = [v for v in entry.get("versions", []) if v.get("versionType") not in SKIPPED_SCHEMES]
    has_cpe23 = any(c.startswith("cpe:2.3:") for c in entry.get("cpes", []))
    return bool(renderable) and has_cpe23


# ── the conversion ───────────────────────────────────────────────────────────────────────────────


def find_owners(affected: list[dict]) -> dict[str, list[int]]:
    """Which `affected` entries own each CPE (by match key)."""
    owners: dict[str, list[int]] = {}
    for i, entry in enumerate(affected):
        if not nvd_style(entry):
            continue
        for cpe in entry["cpes"]:
            who = owners.setdefault(any_version(cpe), [])
            if i not in who:  # Fortinet-style entries list one CPE per exact version
                who.append(i)
    return owners


def apply_nvd(affected: list[dict], configs: list[dict]) -> list[str]:
    """Replace each CPE-bearing entry's versions with NVD's. Returns what needs a human."""
    owners = find_owners(affected)
    problems = []
    found: dict[int, list[dict]] = {}  # entry index -> NVD's versions for it
    platforms: dict[int, list[str]] = {}  # entry index -> platform names

    # Step 1: hand every NVD match to the one entry that owns its CPE.
    for config in configs:
        touched = set()
        for node in config["nodes"]:
            for m in node["cpeMatch"]:
                if m["criteria"] in PLATFORMS and not m["vulnerable"]:
                    continue  # "running on" context, handled below
                if "versionStartExcluding" in m:
                    problems.append(f"no CVE5 form for versionStartExcluding: {m}")
                    continue
                if m["criteria"].startswith("cpe:/"):
                    continue  # never from NVD; only seen when round-tripping our own render

                who = owners.get(any_version(m["criteria"]), [])
                if not who:
                    # NVD is narrower than one of ours (BIND "-"/"supported_preview" under our "*")
                    broader = [c for c in owners if covers(c, any_version(m["criteria"]))]
                    who = owners[broader[0]] if len(broader) == 1 else []

                v = to_version(m)
                if len(who) > 1:
                    # one entry per release line sharing a CPE: an unchanged range stays where it is
                    who = [i for i in who if key(v) in map(key, affected[i].get("versions", []))]
                if len(who) != 1:
                    problems.append(f"{'no' if not who else 'several'} affected entries own {m['criteria']} {key(v)}")
                    continue

                touched.add(who[0])
                versions = found.setdefault(who[0], [])
                if key(v) not in map(key, versions):
                    versions.append(v)

        # Platforms in this config apply to every entry it touched.
        names = [PLATFORMS[m["criteria"]] for n in config["nodes"] for m in n["cpeMatch"] if m["criteria"] in PLATFORMS]
        if names:
            for i in touched:
                platforms[i] = names

    # Step 2: write NVD's versions into each entry.
    for i, entry in enumerate(affected):
        if not nvd_style(entry):
            continue
        if any(split_cpe(c)[5:6] not in (["*"], ["-"]) for c in entry["cpes"]):
            problems.append(f"CPEs pin exact versions, edit by hand: {entry.get('vendor')}/{entry.get('product')}")
            continue
        if i not in found:
            problems.append(f"NVD has no ranges for {entry.get('vendor')}/{entry.get('product')}")
            continue

        old = entry.get("versions", [])
        kept = [v for v in old if v.get("versionType") in SKIPPED_SCHEMES]
        scheme = next((v["versionType"] for v in old if v.get("versionType") not in SKIPPED_SCHEMES | {None}), None)
        by_key = {key(v): v for v in old}

        new = []
        for v in found[i]:
            if key(v) in by_key:
                new.append(by_key[key(v)])  # unchanged range keeps its versionType and changes
            elif scheme:
                new.append({**v, "versionType": scheme})
            else:
                new.append(v)

        entry["versions"] = new + kept
        if i in platforms:
            entry["platforms"] = platforms[i]

    return problems


def main() -> None:
    record_path, nvd_path = sys.argv[1:3]
    with open(record_path) as f:
        record = json.load(f)
    with open(nvd_path) as f:
        configs = json.load(f)

    for p in apply_nvd(record["containers"]["cna"]["affected"], configs):
        print("CHECK:", p)

    with open(record_path, "w") as f:
        json.dump(record, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
