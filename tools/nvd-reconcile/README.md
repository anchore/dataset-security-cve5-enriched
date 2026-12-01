# NVD reconcile (ENTERPRISE-9505)

Catches NVD changing the CPE section of a CVE we already curated, and lets a curator pull the good changes into the
enriched CVE5 records (`affected[].cpes` and `versions`). Nothing is applied automatically and no CPE is ever removed.

## Use it

**Daily:** `bash daily.sh` refreshes the NVD data, does steps 1–3 below, and opens the cards. Then work the
cards (step 4) and push (step 5).

Run everything from the enriched repo (`~/workspace/dataset-security-cve5-enriched`). `T` is this folder.

1. **Watch.** Fingerprints NVD's `configurations` for every record and commits two snapshots when one changed:
   "ours", then "NVD now". This branch is for review only; never push it.

       git switch -c nvd-changes/$(date +%m-%d-%Y) origin/main
       python3 $T/../../.github/scripts/nvd_digests.py        # prints "N changed records"

2. **Report.** One card per CPE that NVD added or changed, with a suggestion and the evidence (CNA text, GHSA).

       python3 $T/reconcile_view.py $(git rev-parse --short HEAD~1) $(git rev-parse --short HEAD) > $T/reports/reconcile-$(date +%Y-%m-%d).toml

   Optional: `python3 $T/rerun_watcher.py <ours> <nvd>` just counts no-change / range-changed / needs-a-human.

3. **Fix branch.** Edits land here.

       git switch -c nvd-fixes/$(date +%m-%d-%Y) origin/main

4. **Work the cards.** `code $T/reports/reconcile-<date>.toml` opens it as cards (needs the extension below).

   | Suggestion | Meaning | Usually |
   |---|---|---|
   | SKIP | downstream vendor (NetApp, Debian, Red Hat...) or a generic CPE | "Skip all SKIPs" at the top |
   | ADD | NVD has a new name for the same product | add |
   | TAKE NVD | NVD's ranges are better than ours | take |
   | PROBABLY SAME / KEEP OURS | same range written differently | glance, skip |
   | DECIDE | read the evidence | your call |

   Click the big suggested button (or `a` add, `t` take, `s` skip). A preview diff of the JSON appears: `y` applies,
   `esc` cancels. `j`/`k` move, `o` opens the record. If it refuses, it says why; pick an entry or edit by hand.

5. **Push.**

       git diff --stat && git commit -s -am "nvd fixes <date>" && git push -u fork HEAD

Undo: `git checkout -- <file>` reverts a record; "reopen" on a card puts it back on the list.

## apply.py (what the cards call)

    python3 apply.py <report> <line> add|take|skip --cve CVE-X --key vendor:product [--entry N] [--dry-run]
    python3 apply.py <report> 0 skip-all
    python3 apply.py --selftest

- add: put NVD's CPE in the `affected` entry that owns it; versions untouched.
- take: add, then make that entry's versions NVD's (unchanged ranges keep their versionType and changes).
- Edits `data/<year>/<n/1000>/CVE-X.json`; refuses on `main` and `nvd-changes/*`, and when it can't tell which entry
  owns the CPE. An entry with no `cpes` first gets the CPEs we publish today with its ranges, so none are dropped.
- Refuses what CVE5 can't say: NVD `versionStartExcluding`, NVD update slots (`update p1`), and one entry whose CPEs
  get different ranges from NVD.

## Setup

Expects `~/workspace/vulnerability-data-tools/nvd/.tmp` (nvd-input.db, nvd-data-overrides, cvelist-v5,
github-advisory-database). Override with `NVD_DB=` / `OVERRIDES_REPO=` / `ENRICHED=`. Python 3.10+.

Extension: `ln -s "$PWD/vscode-reconcile" ~/.vscode/extensions/anchore-local.nvd-reconcile-0.0.1`, then quit and
reopen VS Code. Settings: `reconcile.python`, `reconcile.enrichedRepo`.
