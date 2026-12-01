// Reads a reconcile-*.toml report (written by ../reconcile_view.py, marked by ../apply.py) into plain objects:
//   { summary: [lines], folds: [{cve, text}], records: [{cve, ours, items, evidence}] }

// An [nvd] line: "vendor:product" = { affected = [...], change = "new", suggest = "ADD" }  # why
const ITEM = /^"([^"]+)"\s*=\s*\{\s*affected = (\[.*\]), change = "(\w+)", suggest = "([^"]+)" \}\s*(?:#\s*(.*))?$/;
// A line apply.py marked done: "# done(add) <original line>"
const DONE = /^# done\((\w+)\) (.*)$/;
// An [ours] line: "vendor:product" = [ "ranges" ]
const OURS = /^"([^"]+)"\s*=\s*(\[.*\])\s*$/;

function parse(text) {
  const out = { summary: [], folds: [], records: [] };
  let rec = null;
  let section = null;

  text.split("\n").forEach((l, i) => {
    let m;

    // "# ─── CVE-X ───" starts a new record.
    if ((m = l.match(/^# ─── (CVE-\d+-\d+)/))) {
      rec = { cve: m[1], ours: [], items: [], evidence: {} };
      out.records.push(rec);
      section = null;

    // Before the first record: the summary and the folded CPEs.
    } else if (!rec) {
      if ((m = l.match(/^#\s{3}(CVE-\S+)\s+(.*)$/))) out.folds.push({ cve: m[1], text: m[2] });
      else if (l.startsWith("# ")) out.summary.push(l.slice(2));

    } else if ((m = l.match(/^\[(ours|nvd|evidence)\]/))) {
      section = m[1];

    } else if (section === "ours" && (m = OURS.exec(l))) {
      rec.ours.push({ key: m[1], ranges: JSON.parse(m[2]) });

    } else if (section === "nvd") {
      const d = DONE.exec(l);
      if ((m = ITEM.exec(d ? d[2] : l))) {
        rec.items.push({
          line: i,
          key: m[1],
          affected: JSON.parse(m[2]),
          change: m[3],
          suggest: m[4],
          why: m[5] || "",
          done: d ? d[1] : null,
        });
      }

    } else if (section === "evidence" && (m = l.match(/^(\w+)\s*=\s*(.*)$/))) {
      try { rec.evidence[m[1]] = JSON.parse(m[2]); } catch { rec.evidence[m[1]] = m[2]; }
    }
  });

  return out;
}

module.exports = { parse, DONE };
