"""Act on one [nvd] line of a reconcile-*.toml report: edit the CVE's enriched JSON record, then mark the line done.

    python3 apply.py <report.toml> <line> add|take|ranges|new|skip [--cve CVE-X --key vendor:product] [--entry N] [--dry-run]
    python3 apply.py <report.toml> 0 skip-all        # mark every suggest = "SKIP" line done
    python3 apply.py <report.toml> 0 curate --cve CVE-X   # only bring in our TOML curation
    python3 apply.py --selftest                      # read-only checks against real records

  add   add NVD's CPE(s) for vendor:product to the `affected` entry that owns them; versions untouched
  take  add, then make that entry's versions NVD's (unchanged ranges keep their versionType and changes)
  ranges  put NVD's ranges for vendor:product on the entries in --entry (e.g. 0,2), without adding its CPE
  new   give NVD's CPE its own new entry with NVD's ranges (a different product from the others);
        optional --package NAME and --cpe CPE (repeatable)
  skip  don't take NVD's change; just mark the line done

All of them first bring in our spec TOML curation (from cve-data-enrichment) when no entry in the record
has CPEs yet, so nothing we curated is lost. The note says when that happened.

Edits data/<year>/<n/1000>/CVE-X.json in $ENRICHED on its current branch (refused on main and nvd-changes/*).

Which entry: the one whose `cpes` already has vendor:product, else the only entry, else the one whose
product is the CPE product. Anything else is refused with the entries listed; pass --entry N to choose.
An entry with no `cpes` first gets the CPEs we publish today with its ranges (nvd-data-overrides), so
none are dropped.

The last line printed is always `RESULT {json}` with ok, action, cve, key, line, path, entry, note,
diff, candidates. The VS Code extension reads it.
"""
import argparse
import difflib
import json
import os
import re
import sqlite3
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from nvd_to_cve5 import SKIPPED_SCHEMES, covers, key, split_cpe, to_version  # noqa: E402

TMP = os.path.expanduser("~/workspace/vulnerability-data-tools/nvd/.tmp")
ENRICHED = os.path.expanduser(os.environ.get("ENRICHED") or "~/workspace/dataset-security-cve5-enriched")
NVD_DB = os.environ.get("NVD_DB", f"{TMP}/nvd-input.db")
OVERRIDES = os.environ.get("OVERRIDES_REPO", f"{TMP}/nvd-data-overrides")
# Our spec TOMLs, already converted to CVE5 `affected` by CI (data/anchore/<year>/CVE-X.json, under adp).
CDE = os.environ.get("CDE_REPO", os.path.expanduser("~/workspace/vulnerability-data-tools/nvd/cve-data-enrichment"))

# An open [nvd] line in a report: "vendor:product" = { ..., suggest = "ADD" }
LINE = re.compile(r'^"([^"]+)"\s*=\s*\{.*suggest = "([^"]+)"')


class Refuse(Exception):
    """A clean "no" with a reason. `candidates` lists the entries the user could pick with --entry."""

    def __init__(self, msg, candidates=None):
        super().__init__(msg)
        self.candidates = candidates or []


# ── small helpers ────────────────────────────────────────────────────────────────────────────────


def short(cpe: str) -> str:
    """vendor:product"""
    return ":".join(split_cpe(cpe)[3:5]).replace("\\", "")


def any_version(cpe: str) -> str:
    """The CPE with version and update set to *. Ranges live in `versions`, not in the CPE."""
    p = split_cpe(cpe)
    p[5] = p[6] = "*"
    return ":".join(p)


def dumps(record: dict) -> str:
    """Byte-identical to how enriched's files are written."""
    return json.dumps(record, indent=2, sort_keys=True, ensure_ascii=False)


def record_path(cve: str) -> str:
    _, year, number = cve.split("-")
    return os.path.join(ENRICHED, "data", year, str(int(number) // 1000), f"{cve}.json")


def norm(s: str) -> str:
    """Lowercase, with every run of non-alphanumerics as one _, for loose name matching."""
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def describe(i: int, e: dict) -> str:
    return f"#{i} {e.get('vendor')}/{e.get('product')} ({len(e.get('cpes', []))} cpes)"


# ── reading the report ───────────────────────────────────────────────────────────────────────────


def context(lines: list[str], n: int) -> str:
    """CVE of the record block holding line n (0-based)."""
    start = next(i for i in range(n, -1, -1) if lines[i].startswith("# ─── "))
    return re.search(r"CVE-\d+-\d+", lines[start]).group()


def find_line(rlines: list[str], n: int, cve: str | None, key_: str | None) -> int:
    """The report line to act on.

    With --cve/--key, a line that moved is found again; a stale or done one is refused.
    """
    m = LINE.match(rlines[n]) if 0 <= n < len(rlines) else None
    if m and (cve is None or context(rlines, n) == cve) and (key_ is None or m.group(1) == key_):
        return n
    if cve is None or key_ is None:
        raise Refuse(f"line {n + 1} isn't an open [nvd] CPE line")

    # The line moved: look for it by CVE and key.
    hits = [i for i, l in enumerate(rlines)
            if (mm := LINE.match(l)) and mm.group(1) == key_ and context(rlines, i) == cve]
    if len(hits) == 1:
        return hits[0]

    done = any(l.startswith("# done(") and f'"{key_}"' in l and context(rlines, i) == cve
               for i, l in enumerate(rlines))
    raise Refuse(f"{cve} {key_} is already done" if done else f"{cve} {key_} isn't an open line in this report")


# ── NVD, and what we publish today ───────────────────────────────────────────────────────────────


def nvd_matches(cve: str) -> list[dict]:
    """NVD's vulnerable cpeMatch entries for a CVE, from nvd-input.db."""
    db = sqlite3.connect(NVD_DB)
    row = db.execute("select record from results where id = ?", (f"{cve.split('-')[1]}/{cve.lower()}",)).fetchone()
    if not row:
        raise Refuse(f"{cve} not in {NVD_DB}")

    matches = []
    for c in json.loads(row[0])["item"]["cve"].get("configurations", []):
        for node in c["nodes"]:
            matches += [m for m in node["cpeMatch"] if m["vulnerable"]]
    return matches


def published_cpes(cve: str, entry: dict) -> list[str]:
    """CPEs we publish today (nvd-data-overrides) whose ranges are this entry's, i.e. what render made from it."""
    path = os.path.join(OVERRIDES, "data", cve.split("-")[1], f"{cve}.json")
    if not os.path.exists(path):
        return []

    mine = {key(v) for v in entry.get("versions", []) if v.get("versionType") not in SKIPPED_SCHEMES}

    by_cpe: dict[str, set] = {}
    for c in json.load(open(path))["cve"].get("configurations", []):
        for node in c["nodes"]:
            for m in node["cpeMatch"]:
                if m["vulnerable"]:
                    by_cpe.setdefault(any_version(m["criteria"]), set()).add(key(to_version(m)))

    return [c for c, ks in by_cpe.items() if mine and ks <= mine]


def bring_in_curation(record: dict, cve: str) -> str:
    """If no entry in the record has CPEs yet, replace `affected` with our TOML curation.

    Until all TOML curation is migrated into enriched, most records still hold only the CNA's data.
    Bringing ours in first means a decision on the card is made against our real curation.
    Returns a note, or "" when nothing changed.
    """
    affected = record["containers"]["cna"]["affected"]
    if any(e.get("cpes") for e in affected):
        return ""  # already curated in enriched

    path = os.path.join(CDE, "data", "anchore", cve.split("-")[1], f"{cve}.json")
    if not os.path.exists(path):
        return ""  # no TOML for this CVE

    ours = json.load(open(path))["adp"]["affected"]
    for e in ours:
        e.setdefault("defaultStatus", "unaffected")  # what curated records in enriched carry
    record["containers"]["cna"]["affected"] = ours
    return "brought in our curation from the spec TOML (cve-data-enrichment)"


def nvd_versions(matches: list[dict], short_: str) -> list[dict]:
    """NVD's ranges for vendor:product as CVE5 `versions`. Refuses what CVE5 can't say."""
    out = []
    for m in matches:
        if short(m["criteria"]) != short_:
            continue

        parts = split_cpe(m["criteria"])
        if "versionStartExcluding" in m:
            raise Refuse(f"NVD starts {short_} after {m['versionStartExcluding']} (exclusive); "
                         "CVE5 can't say that, edit by hand")
        if parts[6] not in ("*", "-") and not any(k.startswith("version") for k in m):
            raise Refuse(f"NVD pins {short_} {parts[5]} update {parts[6]}; CVE5 has no update field, edit by hand")

        v = to_version(m)
        if key(v) not in map(key, out):
            out.append(v)
    return out


# ── working out the edit ─────────────────────────────────────────────────────────────────────────


def owner(affected: list[dict], short_: str, pick: int | None) -> int:
    """Index of the `affected` entry that owns vendor:product. Refuses when it isn't clear."""
    if pick is not None:
        if not 0 <= pick < len(affected):
            raise Refuse(f"--entry {pick} doesn't exist", [describe(i, e) for i, e in enumerate(affected)])
        return pick

    vendor, product = short_.split(":")

    def has_cpe(e):
        return any(short(c) == short_ for c in e.get("cpes", []))

    def only_entry(e):
        return len(affected) == 1

    def same_product(e):
        # Same product name only counts if the vendor matches too, or the entry has no CPEs yet.
        # (A Go port of brotli is not Google's brotli.)
        same_vendor = norm(e.get("vendor")) == norm(vendor)
        return norm(e.get("product")) == norm(product) and (same_vendor or not e.get("cpes"))

    def renders(i):
        # Entries whose versions are all git commits or dates never become CPE ranges.
        return any(v.get("versionType") not in SKIPPED_SCHEMES for v in affected[i].get("versions", []))

    # Try each rule in order; the first one that picks exactly one entry wins.
    for rule in (has_cpe, only_entry, same_product):
        hits = [i for i, e in enumerate(affected) if rule(e)]
        if len(hits) > 1 and len([i for i in hits if renders(i)]) == 1:
            hits = [i for i in hits if renders(i)]  # e.g. the kernel's git-commit entry vs its version entry
        if len(hits) == 1:
            return hits[0]
        if hits:
            raise Refuse(f"{len(hits)} entries could own {short_}; pick one with --entry N",
                         [describe(i, affected[i]) for i in hits])

    raise Refuse(f"no entry owns {short_}; pick one with --entry N", [describe(i, e) for i, e in enumerate(affected)])


def new_cpes(have: list[str], nvd: list[str]) -> list[str]:
    """NVD CPEs not already covered by ours.

    NVD's `*` target software is only looser than our pin, not a new CPE.
    """

    def loose(c):
        p = split_cpe(c)
        p[10] = "*"
        return ":".join(p)

    return [c for c in nvd if not any(covers(h, c) or loose(h) == c for h in have)]


def take_versions(e: dict, matches: list[dict], short_: str) -> None:
    """Replace the entry's versions with NVD's for vendor:product."""
    # Every CPE in the entry shares its versions, so NVD must give them all the same ranges.
    sets = {}
    for s in {short(c) for c in e["cpes"]}:
        vs = nvd_versions(matches, s)
        if vs:
            sets[s] = sorted(map(str, map(key, vs)))
    if len({tuple(v) for v in sets.values()}) > 1:
        raise Refuse("NVD gives different ranges to CPEs in this entry: "
                     + "; ".join(f"{s} {v}" for s, v in sorted(sets.items())) + ". Edit by hand")

    old = e.get("versions", [])
    kept = [v for v in old if v.get("versionType") in SKIPPED_SCHEMES]  # date/git ranges never come from NVD
    scheme = next((v["versionType"] for v in old if v.get("versionType") not in SKIPPED_SCHEMES | {None}), None)

    want = nvd_versions(matches, short_)
    wanted = set(map(key, want))
    have = {key(v) for v in old}

    # Unchanged ranges stay where they were, and new ones go where the first dropped one was,
    # so the diff shows only what NVD changed.
    added = [{**v, "versionType": scheme} if scheme else v for v in want if key(v) not in have]
    out = []
    for v in old:
        if key(v) in wanted or v in kept:
            out.append(v)
        elif added:
            out += added
            added = []
    e["versions"] = out + added


def plan(cve: str, short_: str, action: str, picks: list[int] | None = None,
         package: str | None = None, extra_cpes: list[str] | None = None) -> dict:
    """Work out the edit without writing anything."""
    path = record_path(cve)
    rel = os.path.relpath(path, ENRICHED)
    if not os.path.exists(path):
        if action == "skip":
            return {"path": path, "after": None, "entry": None, "note": "", "diff": ""}
        raise Refuse(f"{rel} isn't on enriched's current branch")

    before = open(path, encoding="utf-8").read()
    record = json.loads(before)

    # Step 1: make sure the record holds our curation. Skip stops here.
    notes = [n for n in [bring_in_curation(record, cve)] if n]
    if action == "skip":
        after = dumps(record)
        return {"path": path, "after": after, "entry": None, "note": "; ".join(notes),
                "diff": unified(before, after, rel) if notes else ""}

    affected = record["containers"]["cna"]["affected"]
    matches = nvd_matches(cve)
    nvd = list(dict.fromkeys(any_version(m["criteria"]) for m in matches if short(m["criteria"]) == short_))
    if not nvd:
        raise Refuse(f"NVD lists no vulnerable {short_} for {cve} now (changed since the report?)")

    # New: NVD's CPE is a different product than any entry (e.g. GeoNetwork on a GeoServer CVE),
    # so it gets its own entry with NVD's ranges.
    if action == "new":
        vendor, product = short_.split(":")
        # ponytail: versionType copied from the record's other entries; the reviewer checks it in the diff
        scheme = next((v["versionType"] for e in affected for v in e.get("versions", [])
                       if v.get("versionType") not in SKIPPED_SCHEMES | {None}), "custom")
        e = {"defaultStatus": "unaffected", "vendor": vendor, "product": product,
             "cpes": nvd + [c for c in extra_cpes or [] if c not in nvd],
             "versions": [{**v, "versionType": scheme} for v in nvd_versions(matches, short_)]}
        if package:
            e["packageName"] = package  # optional: only registry libraries (maven, npm, ...) carry one
        affected.append(e)
        i = len(affected) - 1
        notes.append(f"new entry #{i} for {short_}, versionType {scheme}")
        after = dumps(record)
        return {"path": path, "after": after, "entry": describe(i, affected[i]), "note": "; ".join(notes),
                "diff": unified(before, after, rel)}

    # Ranges: put NVD's ranges for this CPE on entries the user picks, without adding the CPE.
    # For when NVD's CPE is one we don't want but its ranges show ours are wrong.
    if action == "ranges":
        if not picks:
            raise Refuse(f"which of our entries should get NVD's {short_} ranges? Pick one, or all",
                         [describe(i, e) for i, e in enumerate(affected)])
        for i in picks:
            owner(affected, short_, i)  # refuses an index that doesn't exist
            take_versions(affected[i], matches, short_)
            notes.append(f"NVD's {short_} ranges on {describe(i, affected[i])}")
        after = dumps(record)
        return {"path": path, "after": after, "entry": ", ".join(f"#{i}" for i in picks),
                "note": "; ".join(notes), "diff": unified(before, after, rel)}

    # Step 2: add NVD's CPE (and for take, its ranges) to the entry that owns it.
    if picks and len(picks) > 1:
        raise Refuse(f"{action} goes into one entry; pick one")
    i = owner(affected, short_, picks[0] if picks else None)
    e = affected[i]

    # An entry with no cpes first gets what we publish today, so adding NVD's doesn't drop ours.
    if not e.get("cpes"):
        today = published_cpes(cve, e)
        e["cpes"] = today
        if today:
            notes.append(f"filled cpes with the {len(today)} we publish today")

    added = new_cpes(e["cpes"], nvd)
    e["cpes"] += added
    notes += [f"added {c}" for c in added] or [f"{short_} already in this entry"]

    if action == "take":
        take_versions(e, matches, short_)

    after = dumps(record)
    return {"path": path, "after": after, "entry": describe(i, e), "note": "; ".join(notes),
            "diff": unified(before, after, rel)}


def unified(before: str, after: str, rel: str) -> str:
    return "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), f"a/{rel}", f"b/{rel}"))


# ── main ─────────────────────────────────────────────────────────────────────────────────────────


def emit(res: dict) -> int:
    print("RESULT " + json.dumps(res))
    return 0 if res["ok"] else 1


# What each action means, in words a reviewer reads in DECISIONS.md.
DID = {"add": "added NVD's CPE", "take": "took NVD's ranges", "skip": "skipped, kept ours",
       "ranges": "put NVD's ranges on our entries, without its CPE",
       "new": "added NVD's CPE as a new entry with NVD's ranges"}


def log_decisions(rlines: list[str], lines: list[int], action: str, entry: str | None = None) -> None:
    """Append one line per decision to DECISIONS.md in the enriched repo, for the PR reviewer.
    It rides along in the fix branch's PR; delete it before merging."""
    path = os.path.join(ENRICHED, "DECISIONS.md")
    new = not os.path.exists(path)
    with open(path, "a") as f:
        if new:
            f.write("# NVD reconcile decisions\n\nOne line per card. Delete this file before merging.\n\n")
        for i in lines:
            key_ = LINE.match(rlines[i]).group(1)
            nvd = re.search(r"affected = (\[[^]]*\])", rlines[i])
            why = rlines[i].split("#", 1)[1].strip() if "#" in rlines[i] else ""
            f.write(f"- {context(rlines, i)} `{key_}`: {DID[action]}"
                    + (f" (into {entry})" if entry else "")
                    + (f". NVD: {nvd.group(1)}" if nvd else "")
                    + (f". {why}" if why else "") + "\n")


def mark_done(report: str, rlines: list[str], lines: list[int], action: str, entry: str | None = None) -> None:
    log_decisions(rlines, lines, action, entry)
    for i in lines:
        rlines[i] = f"# done({action}) {rlines[i]}"
    open(report, "w").write("\n".join(rlines))


def current_branch() -> str:
    return subprocess.run(["git", "-C", ENRICHED, "branch", "--show-current"],
                          capture_output=True, text=True).stdout.strip()


def check_branch() -> None:
    """Records are only edited on a fix branch."""
    branch = current_branch()
    if branch in ("main", "master", "") or branch.startswith("nvd-changes/"):
        raise Refuse(f"enriched is on {branch or 'a detached HEAD'}; make a fix branch first: "
                     "git switch -c nvd-fixes/<date> origin/main")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("report", nargs="?")
    ap.add_argument("line", nargs="?", type=int)
    ap.add_argument("action", nargs="?", choices=("add", "take", "ranges", "new", "skip", "skip-all", "curate"))
    ap.add_argument("--cve")
    ap.add_argument("--key")
    ap.add_argument("--entry", help="entry index, or several for ranges: 0,2")
    ap.add_argument("--package", help="new: the entry's packageName, e.g. org.geonetwork-opensource:gn-web-app")
    ap.add_argument("--cpe", action="append", default=[], help="new: an extra CPE for the entry (repeatable)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()

    if a.selftest:
        return selftest()
    if not (a.report and a.line is not None and a.action):
        ap.error("need <report> <line> <action>")

    res = {"ok": False, "action": a.action, "cve": a.cve, "key": a.key, "line": a.line, "path": None,
           "entry": None, "note": "", "diff": "", "candidates": []}
    rlines = open(a.report).read().split("\n")

    try:
        if a.action == "skip-all":
            hits = [i for i, l in enumerate(rlines) if (m := LINE.match(l)) and m.group(2) == "SKIP"]

            # Skipping still brings in our curation, once per record.
            curated = set()
            for i in hits:
                cve = context(rlines, i)
                if cve in curated:
                    continue
                r = plan(cve, LINE.match(rlines[i]).group(1), "skip")
                if r["diff"]:
                    check_branch()
                    curated.add(cve)
                    if not a.dry_run:
                        open(r["path"], "w", encoding="utf-8").write(r["after"])

            if not a.dry_run:
                mark_done(a.report, rlines, hits, "skip")
            note = f"marked {len(hits)} SKIP lines done"
            if curated:
                note += f"; brought in our curation for {len(curated)} records"
            res.update(ok=True, note=note)
            print(note)
            return emit(res)

        if a.action == "curate":
            # Only bring in our curation for one CVE; no report line is marked.
            if not a.cve:
                raise Refuse("curate needs --cve")
            r = plan(a.cve, "", "skip")
            if r["diff"]:
                check_branch()
                if not a.dry_run:
                    open(r["path"], "w", encoding="utf-8").write(r["after"])
            note = r["note"] or "already curated in enriched (or no spec TOML for it)"
            res.update(ok=True, path=r["path"], note=note, diff=r["diff"])
            print(r["diff"] or "(no change to the record)")
            print(f"note: {note}")
            return emit(res)

        n = find_line(rlines, a.line - 1, a.cve, a.key)
        short_ = LINE.match(rlines[n]).group(1)
        cve = context(rlines, n)
        res.update(cve=cve, key=short_, line=n + 1, path=record_path(cve))

        if a.action != "skip":
            check_branch()  # add/take always edit, so refuse early, before the preview

        picks = [int(x) for x in a.entry.split(",")] if a.entry else None
        r = plan(cve, short_, a.action, picks, a.package, a.cpe)
        if r["diff"]:
            check_branch()  # a skip only edits when it brings in our curation
        res.update(entry=r["entry"], note=r["note"], diff=r["diff"])
        print(f"{a.action}: {short_} -> {r['entry']} (branch {current_branch()})")
        print(r["diff"] or "(no change to the record)")
        print(f"note: {r['note']}")

        if not a.dry_run:
            if r["diff"]:
                open(r["path"], "w", encoding="utf-8").write(r["after"])
                print(r["path"])
            mark_done(a.report, rlines, [n], a.action, r["entry"])
        res["ok"] = True

    except Refuse as e:
        res.update(note=str(e), candidates=e.candidates)
        print(f"apply: {e}" + "".join(f"\n  {c}" for c in e.candidates), file=sys.stderr)

    return emit(res)


# ── selftest ─────────────────────────────────────────────────────────────────────────────────────


def selftest() -> int:
    """Read-only: pure checks, then a dry plan on every CVE of the latest report (refusals are fine, crashes aren't)."""
    # new_cpes: a looser or narrower spelling of ours is not new; a different product is.
    a = "cpe:2.3:a:dalibo:postgresql_anonymizer:*:*:*:*:*:postgresql:*:*"
    assert new_cpes([a], ["cpe:2.3:a:dalibo:postgresql_anonymizer:*:*:*:*:*:*:*:*"]) == []
    assert new_cpes(["cpe:2.3:a:isc:bind:*:*:*:*:*:*:*:*"], ["cpe:2.3:a:isc:bind:*:*:*:*:-:*:*:*"]) == []
    assert new_cpes([a], ["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"]) == ["cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"]

    # owner: another vendor's brotli must not get Google's entry.
    two = [{"product": "brotli", "cpes": ["cpe:2.3:a:google:brotli:*:*:*:*:*:*:*:*"]}, {"product": "woff2"}]
    assert owner(two, "google:brotli", None) == 0 and owner(two, "google:woff2", None) == 1
    try:
        owner(two, "andybalholm:brotli", None)
        raise AssertionError("other vendor's brotli was given Google's entry")
    except Refuse as e:
        assert "--entry" in str(e)

    # find_line: finds the line by number and by CVE + key.
    rep = ["# ─── CVE-2026-1 ─", "", "[nvd]", '"a:b" = { affected = [ "x" ], change = "new", suggest = "ADD" }']
    assert find_line(rep, 0, "CVE-2026-1", "a:b") == 3 and find_line(rep, 3, None, None) == 3

    # Dry run "take" on every line of the latest report, done lines included.
    rdir = os.path.join(HERE, "reports")
    reports = sorted(f for f in os.listdir(rdir) if f.startswith("reconcile-"))
    if reports:
        rl = open(os.path.join(rdir, reports[-1])).read().split("\n")
        tally = {"ok": 0, "refused": 0}
        for n, l in enumerate(rl):
            undone = l.removeprefix(l[:l.find('"')] if l.startswith("# done(") else "")
            m = LINE.match(undone)
            if not m:
                continue
            try:
                r = plan(context(rl, n), m.group(1), "take")
                json.loads(r["after"])
                tally["ok"] += 1
            except Refuse:
                tally["refused"] += 1
        print(f"{reports[-1]}: {tally}")

    print("selftest ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
