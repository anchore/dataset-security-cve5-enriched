"""Round trip: enriched affected -> collider render -> nvd_to_cve5 -> same affected.

Fails if any record comes back different without being flagged for a human.

    cd ~/workspace/security-data-collider
    uv run --frozen python <this folder>/test_nvd_to_cve5.py <enriched data dir>
"""
import copy
import glob
import json
import os
import sys
from collections import Counter
from types import SimpleNamespace

from anchore_security_data_collider.providers.cve5.enriched.cpe import construct_cpe_applicability_statement

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from nvd_to_cve5 import SKIPPED_SCHEMES, apply_nvd, key, nvd_style  # noqa: E402


def versions(affected: list[dict]) -> list:
    """Each NVD-style entry's ranges, comparable across two copies of the record."""
    return [sorted(tuple(map(str, key(v))) for v in e.get("versions", []) if v.get("versionType") not in SKIPPED_SCHEMES)
            for e in affected if nvd_style(e)]


results, silent = Counter(), []
for path in glob.iglob(f"{sys.argv[1]}/**/*.json", recursive=True):
    affected = json.load(open(path))["containers"]["cna"].get("affected", [])
    if not any(e.get("cpes") for e in affected):
        continue

    # Render our record to NVD format the way collider does.
    try:
        configs = construct_cpe_applicability_statement(SimpleNamespace(affected=affected)) or []
    except ValueError:  # bad version string in the data; render can't handle it either
        results["render_fails"] += 1
        continue

    # Convert it back and check nothing moved without a flag.
    after = copy.deepcopy(affected)
    flagged = bool(apply_nvd(after, configs))
    same = versions(after) == versions(affected)
    results[("identical" if same else "different") + ("+flagged" if flagged else "")] += 1
    if not same and not flagged:
        silent.append(path)

print(dict(results))
assert not silent, f"changed without a flag: {silent[:5]}"
