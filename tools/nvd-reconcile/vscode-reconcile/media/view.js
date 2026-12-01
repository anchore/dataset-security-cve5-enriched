// Card view for one reconcile report. Talks to extension.js by postMessage; never edits anything itself.
//
// Flow: extension sends {type: "data"} -> render() draws the page -> a click or key calls act()
// -> extension runs apply.py --dry-run and sends {type: "preview"} -> "y" calls confirm()
// -> extension runs apply.py for real and sends {type: "applied"}.
(function () {
  // Outside VS Code (opening the file in a browser), log messages instead of sending them.
  const vscode = typeof acquireVsCodeApi === "function"
    ? acquireVsCodeApi()
    : { postMessage: (m) => console.log("post", JSON.stringify(m)), getState() {}, setState() {} };

  // ── constants ──────────────────────────────────────────────────────────────

  // Suggestion -> the default action. DECIDE has no default on purpose.
  // PROBABLY SAME means ours is the same range written differently.
  const SUGGESTED = { SKIP: "skip", ADD: "add", "TAKE NVD": "take", "KEEP OURS": "skip", "PROBABLY SAME, glance": "skip" };

  const LABEL = { add: "Add CPE", take: "Take NVD ranges", ranges: "Use NVD ranges on ours", new: "New entry", skip: "Skip" };
  const VERB = {
    add: "add NVD's CPE, keep our ranges",
    take: "add the CPE and replace our ranges with NVD's",
    ranges: "put NVD's ranges on our entry, without its CPE",
    new: "add a new entry with NVD's CPE and ranges",
    skip: "change nothing",
  };
  const TONE = {
    SKIP: "muted", ADD: "green", "TAKE NVD": "blue", DECIDE: "orange", "KEEP OURS": "muted", "PROBABLY SAME, glance": "purple",
  };
  const KEYS = { a: "add", t: "take", s: "skip" };

  // ── small helpers ──────────────────────────────────────────────────────────

  const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]);

  // The record's path relative to the enriched repo (data/...json), from the report's evidence.
  const recordPath = (r) => (String(r.evidence.record || "").match(/data\/\S+\.json/) || [])[0];
  const shortPath = (p) => String(p || "").replace(/^.*?(?=data\/)/, "");
  const post = (m) => vscode.postMessage(m);

  // ── state ──────────────────────────────────────────────────────────────────

  let data = null;  // the last {type: "data"} message
  const saved = vscode.getState() || {};
  const ui = {
    filter: saved.filter || "open",  // "open" | "decide" | "all"
    focus: saved.focus ?? null,      // report line of the focused card
    open: saved.open || {},          // which <details> are expanded
    preview: null,                   // the dry run being shown
    busy: null,                      // line being applied; all buttons are disabled meanwhile
    errors: {},                      // line -> last error
    recent: new Set(),               // lines done this session, kept visible
  };

  const shown = (it) =>
    ui.filter === "all" || ui.recent.has(it.line) || (!it.done && (ui.filter === "open" || it.suggest === "DECIDE"));
  // A record with every card done folds to one line, unless the user opened it again.
  const folded = (r) => r.items.every((i) => i.done) && !ui.open[`rec:${r.cve}`];
  // A finished record the user opened shows all its cards, so any can be reopened.
  const items = (r) => (r.items.every((i) => i.done) ? r.items : r.items.filter(shown));
  const cards = () => data.records.filter((r) => !folded(r)).flatMap((r) => items(r).map((it) => ({ r, it })));
  const find = (line) => cards().find((c) => c.it.line === line);

  // ── rendering: header ──────────────────────────────────────────────────────

  function top(items) {
    const open = items.filter((i) => !i.done);
    const done = items.length - open.length;
    const counts = {};
    open.forEach((i) => (counts[i.suggest] = (counts[i.suggest] || 0) + 1));

    const seg = (f, label, n) =>
      `<button class="seg ${ui.filter === f ? "on" : ""}" data-filter="${f}" aria-pressed="${ui.filter === f}">${label}<span class="n">${n}</span></button>`;
    const pills = Object.entries(counts)
      .sort((a, b) => b[1] - a[1])
      .map(([s, n]) => `<span class="pill tone-${TONE[s] || "muted"}">${esc(s)} ${n}</span>`)
      .join("");

    // apply.py refuses to edit on these branches
    const badBranch = data.branch === "main" || data.branch.startsWith("nvd-changes/");

    return `<header class="top">
      <div class="bar">
        <div class="title"><span class="logo">⇄</span> NVD reconcile <span class="file">${esc(data.file)}</span></div>
        <div class="grow"></div>
        <span class="branch ${badBranch ? "bad" : ""}" title="Record edits land in this branch of dataset-security-cve5-enriched">
          ⎇ ${esc(data.branch)}${badBranch ? " — make a fix branch, edits are refused here" : ""}</span>
        <button class="ghost" data-cmd="openText" title="Show the raw report">Open as text</button>
      </div>
      <div class="progress" role="progressbar" aria-valuemin="0" aria-valuemax="${items.length}" aria-valuenow="${done}">
        <div class="fill" data-pct="${items.length ? (100 * done) / items.length : 100}"></div></div>
      <div class="bar">
        <span class="stat"><b>${done}</b> of ${items.length} done</span>
        ${pills}
        <div class="grow"></div>
        <div class="segs" role="group" aria-label="Filter">
          ${seg("open", "Open", open.length)}${seg("decide", "Decide", counts.DECIDE || 0)}${seg("all", "All", items.length)}
        </div>
        <button class="secondary" data-cmd="skipAll" ${counts.SKIP ? "" : "disabled"}
          title="Mark every open SKIP suggestion done; records are not touched">Skip all SKIPs (${counts.SKIP || 0})</button>
      </div>
    </header>`;
  }

  // ── rendering: one card ────────────────────────────────────────────────────

  // Range chips. Ones missing from `other` get the `mark` class (added / removed).
  function chips(list, other, mark) {
    return list.map((x) => `<span class="chip ${other && !other.includes(x) ? mark : ""}">${esc(x)}</span>`).join("");
  }

  // "Ours -> NVD" ranges for this CPE.
  function compare(r, it) {
    const vendor = it.key.split(":")[0];
    const mine = r.ours.find((o) => o.key === it.key)?.ranges;

    let ours;
    if (mine) {
      ours = chips(mine, it.affected, "removed");
    } else {
      // Not ours yet: show our CPEs from the same vendor, which is usually the rename.
      const kin = r.ours.filter((o) => o.key !== it.key && o.key.split(":")[0] === vendor).map((o) => o.key);
      const kinHtml = kin.length
        ? `<div class="kin">same vendor in ours: ${kin.map((k) => `<code>${esc(k)}</code>`).join(" ")}</div>`
        : "";
      ours = `<span class="none">not in our record</span>${kinHtml}`;
    }

    return `<div class="cmp">
      <div class="side"><div class="lbl">Ours</div>${ours}</div>
      <div class="arrow" aria-hidden="true">→</div>
      <div class="side"><div class="lbl">NVD</div>${chips(it.affected, mine || [], "added")}</div></div>`;
  }

  // Unified diff text with each line colored.
  function diffHtml(text) {
    return esc(text).split("\n").map((l) => {
      let c = "";
      if (/^(\+\+\+|---)/.test(l)) c = "d-file";
      else if (l.startsWith("+")) c = "d-add";
      else if (l.startsWith("-")) c = "d-del";
      else if (l.startsWith("@@")) c = "d-hunk";
      return `<span class="${c}">${l || " "}</span>`;
    }).join("");
  }

  // The dry-run box under the focused card.
  function preview(r, it) {
    const p = ui.preview;
    if (!p || p.line !== it.line) return "";

    if (p.loading || p.applying) {
      return `<div class="preview"><span class="spin"></span>${p.applying ? "Applying" : "Previewing"} ${LABEL[p.action]}…</div>`;
    }

    if (p.error) {
      // When apply.py couldn't tell which entry owns the CPE, offer each entry as a button.
      // Candidates look like "#1 Linux/Linux (0 cpes)".
      let picks = (p.candidates || []).map((cand) => {
        const n = (cand.match(/^#(\d+)/) || [])[1];
        return n == null ? "" : `<button class="pick" data-entry="${n}">${LABEL[p.action]} to ${esc(cand)}</button>`;
      }).join("");
      // Ranges can go on several entries at once.
      const all = (p.candidates || []).map((cand) => (cand.match(/^#(\d+)/) || [])[1]).filter((n) => n != null);
      if (p.action === "ranges" && all.length > 1) {
        picks += `<button class="pick" data-entry="${all.join(",")}">${LABEL.ranges}: all ${all.length} entries</button>`;
      }
      const pickRow = picks ? `<div class="note">Pick the entry it belongs in (you'll see the diff first):</div><div class="row">${picks}</div>` : "";
      return `<div class="preview err"><b>Can't ${esc(p.action)}.</b><pre>${esc(p.error)}</pre>
        ${pickRow}
        <div class="row"><button class="secondary" data-cancel>Close</button></div></div>`;
    }

    const res = p.result || {};
    const target = res.path || recordPath(r);
    return `<div class="preview">
      <div class="target">Will ${VERB[p.action]} in
        <button class="link" data-open="${esc(target)}">${esc(shortPath(target))}</button>
        ${res.entry ? `<span class="blk">entry <code>${esc(res.entry)}</code></span>` : ""}</div>
      ${res.note ? `<div class="note">${esc(res.note)}</div>` : ""}
      ${p.action === "new" ? `<div class="extra">
        <label>packageName <span class="none">(optional, registry libraries only)</span>
          <input data-pkg value="${esc(p.pkg || "")}" placeholder="org.geonetwork-opensource:gn-web-app"></label>
        <label>Extra CPEs <span class="none">(optional, one per line)</span>
          <textarea data-cpes rows="3" placeholder="cpe:2.3:a:org.geonetwork-opensource:gn-web-app:*:*:*:*:*:maven:*:*">${esc((p.cpes || []).join("\n"))}</textarea></label>
        <div class="row"><button class="secondary" data-refresh>Update diff</button></div></div>` : ""}
      <pre class="diff">${p.diff ? diffHtml(p.diff) : '<span class="none">no diff output</span>'}</pre>
      <div class="row">
        <button class="primary" data-confirm>Apply: ${LABEL[p.action]}</button>
        <button class="secondary" data-cancel>Cancel</button>
      </div></div>`;
  }

  function card(r, it) {
    const [vendor, product] = it.key.split(":");
    const name = `<span class="vendor">${esc(vendor)}:</span><span class="product">${esc(product)}</span>`;
    const focus = ui.focus === it.line ? "focus" : "";
    const rel = recordPath(r);

    // Done: one line with undo links.
    if (it.done) {
      const undo = rel && it.done !== "skip"
        ? `<button class="link" data-open="${esc(rel)}" title="Undo the edit there with git">open record to undo</button>`
        : "";
      return `<article class="card done ${focus}" data-line="${it.line}" tabindex="-1">
        <span class="check">✓</span><span class="pill tone-muted">${esc(it.done)}</span>${name}<div class="grow"></div>
        ${undo}
        <button class="link" data-reopen title="Un-mark this line in the report. A record edit stays until you revert it in git.">reopen</button></article>`;
    }

    const def = SUGGESTED[it.suggest];
    const busy = ui.busy != null ? "disabled" : "";

    // Most items are SKIPs: they stay one line until focused.
    if (it.suggest === "SKIP" && !focus) {
      return `<article class="card slim" data-line="${it.line}" tabindex="-1">${name}${chips(it.affected)}
        <span class="why">${esc(it.why)}</span><div class="grow"></div>
        <button class="secondary" data-act="skip" ${busy}>Skip</button></article>`;
    }

    // Full card.
    const small = (a) =>
      `<button class="secondary ${def === a ? "sugg" : ""}" data-act="${a}" ${busy}>${LABEL[a]}</button>`;
    const big = def
      ? `<button class="primary big" data-act="${def}" ${busy}>
           <span>${LABEL[def]} <span class="sub">· suggested</span></span></button>`
      : `<div class="flag">⚑ Your call: no suggested action</div>`;
    const edit = rel
      ? `<button class="secondary" data-open="${esc(rel)}" data-key="${esc(it.key)}"
           title="Open the enriched JSON at this entry and edit it yourself">Edit JSON</button>`
      : "";

    return `<article class="card ${focus} ${def ? "" : "decide"}" data-line="${it.line}" tabindex="-1">
      <div class="head">${name}
        <span class="tag">${it.change === "new" ? "new CPE" : "range change"}</span><div class="grow"></div>
        <span class="pill tone-${TONE[it.suggest] || "muted"}">${def ? "suggest: " : "⚑ "}${esc(it.suggest)}</span></div>
      <div class="why">${esc(it.why)}</div>
      ${compare(r, it)}
      ${ui.errors[it.line] ? `<div class="err-line">${esc(ui.errors[it.line])}</div>` : ""}
      <div class="actions">
        ${big}
        <div class="secs">${small("add")}${small("take")}${small("ranges")}${small("new")}${small("skip")}${edit}</div>
      </div>
      ${preview(r, it)}
    </article>`;
  }

  // ── rendering: one record and the page ─────────────────────────────────────

  // A <details> that remembers whether the user opened it.
  function details(id, summary, body, openByDefault) {
    const open = ui.open[id] ?? openByDefault;
    return `<details data-id="${esc(id)}" ${open ? "open" : ""}><summary>${summary}</summary>${body}</details>`;
  }

  function record(r) {
    const visible = items(r);  // a finished record always shows, folded, so it survives a reload
    if (!visible.length) return "";

    const ev = r.evidence;
    const rel = recordPath(r);
    const list = (xs) => (xs && xs.length
      ? `<ul>${xs.map((x) => `<li><code>${esc(x)}</code></li>`).join("")}</ul>`
      : '<span class="none">none</span>');

    const ours = `<table>${r.ours.map((o) => `<tr><td><code>${esc(o.key)}</code></td><td>${chips(o.ranges)}</td></tr>`).join("")}</table>`;
    const evidence = `<dl>
      <dt>CNA says</dt><dd>${ev.cna_says ? esc(ev.cna_says) : '<span class="none">nothing useful</span>'}</dd>
      <dt>CNA ranges</dt><dd>${list(ev.cna)}</dd>
      <dt>GHSA</dt><dd>${list(ev.ghsa)}</dd></dl>`;
    const file = rel
      ? `<button class="link file" data-open="${esc(rel)}" title="Open the enriched record">${esc(rel)}</button>`
      : '<span class="none">no enriched record</span>';

    if (folded(r)) {
      return `<section class="rec folded" data-cve="${esc(r.cve)}"><div class="rhead">
        <span class="check">✓</span>
        <a class="cve" href="${esc(ev.nvd || `https://nvd.nist.gov/vuln/detail/${r.cve}`)}" title="Open on NVD">${esc(r.cve)} ↗</a>
        ${file}<div class="grow"></div>
        <button class="link" data-fold="${esc(r.cve)}" title="Show the done cards, to reopen one">show</button></div></section>`;
    }
    const refold = r.items.every((i) => i.done)
      ? `<button class="link" data-fold="${esc(r.cve)}">fold</button>` : "";

    // Enriched doesn't have our TOML curation for this record yet (extension.js checks the file).
    const uncurated = r.curated === false
      ? `<span class="pill tone-orange" title="Any Add, Take or Skip here brings it in first">not curated in enriched yet</span>
         <button class="pick" data-curate title="Copy our spec TOML curation into this record, without acting on any card">Bring in our curation</button>`
      : "";

    return `<section class="rec" data-cve="${esc(r.cve)}">
      <div class="rhead">
        <a class="cve" href="${esc(ev.nvd || `https://nvd.nist.gov/vuln/detail/${r.cve}`)}" title="Open on NVD">${esc(r.cve)} ↗</a>
        ${file}
        ${uncurated}
        <div class="grow"></div>
        <span class="count">${r.items.filter((i) => !i.done).length} open</span>${refold}</div>
      ${details(`ours:${r.cve}`, `Our CPEs (${r.ours.length})`, ours, r.ours.length <= 4)}
      ${details(`ev:${r.cve}`, "Evidence", evidence, false)}
      <div class="cards">${visible.map((it) => card(r, it)).join("")}</div>
    </section>`;
  }

  function render(scroll) {
    const app = document.getElementById("app");
    if (!data) return (app.innerHTML = '<p class="empty">Loading…</p>');

    // Keep focus on a visible card: the first open one, else the first one.
    if (ui.focus == null || !find(ui.focus)) {
      ui.focus = cards().find((c) => !c.it.done)?.it.line ?? cards()[0]?.it.line ?? null;
    }

    const items = data.report.records.flatMap((r) => r.items);
    const recs = data.records.map(record).join("");
    const folds = data.report.folds;
    const foldsHtml = folds.length
      ? details("folds", `${folds.length} NVD CPEs are narrower editions of ours (ranges were compared)`,
        `<ul class="folds">${folds.map((f) => `<li><b>${esc(f.cve)}</b> <code>${esc(f.text)}</code></li>`).join("")}</ul>`, false)
      : "";
    const empty = `<div class="empty"><div class="big">✓</div>${
      ui.filter === "decide" ? "No DECIDE items left." : "All done. Nothing left to reconcile."}</div>`;

    app.innerHTML = `${top(items)}<main>${foldsHtml}${recs || empty}</main>
      <footer class="legend"><kbd>j</kbd><kbd>k</kbd> move <kbd>⏎</kbd> suggested <kbd>a</kbd> add <kbd>t</kbd> take <kbd>s</kbd> skip
        <kbd>y</kbd> confirm <kbd>esc</kbd> cancel <kbd>o</kbd> edit JSON</footer>`;

    // Inline styles are blocked by the page's security policy, so set widths from JS.
    app.querySelectorAll(".fill").forEach((el) => (el.style.width = `${el.dataset.pct}%`));
    vscode.setState({ filter: ui.filter, focus: ui.focus, open: ui.open });
    if (scroll) reveal(document.querySelector(".card.focus"));
  }

  // Scroll so the focused card shows with its record's header (CVE, our CPEs) above it.
  // Only scrolls when something is cut off; if record header + card don't fit, the card's top wins.
  function reveal(card) {
    if (!card) return;
    const head = card.closest(".rec") || card;
    const barH = document.querySelector(".top")?.offsetHeight || 0;  // sticky bar covers the top
    const top = head.getBoundingClientRect().top - barH - 8;
    const cardTop = card.getBoundingClientRect().top - barH - 8;
    const bottom = card.getBoundingClientRect().bottom - window.innerHeight + 8;
    if (top >= 0 && bottom <= 0) return;  // already all on screen
    window.scrollBy(0, bottom - top <= 0 ? top : cardTop);
  }

  // ── actions ────────────────────────────────────────────────────────────────

  // Skip applies straight away. Add and take show a dry-run preview first.
  // entry: the affected entry the user picked, when apply.py couldn't tell on its own.
  function act(c, action, entry = null, extra = {}) {
    if (!c || c.it.done || ui.busy != null) return;
    const { r, it } = c;
    ui.focus = it.line;
    delete ui.errors[it.line];

    const msg = { line: it.line, key: it.key, cve: r.cve, action, entry, ...extra };
    if (action === "skip") {
      ui.busy = it.line;
      post({ cmd: "apply", ...msg });
    } else {
      ui.preview = { ...msg, loading: true };
      post({ cmd: "preview", ...msg });
    }
    render(true);
  }

  // Apply the previewed change for real.
  function confirm() {
    const p = ui.preview;
    if (!p || !p.result || p.applying) return;
    p.applying = true;
    ui.busy = p.line;
    post({ cmd: "apply", line: p.line, key: p.key, cve: p.cve, action: p.action, entry: p.entry, pkg: p.pkg, cpes: p.cpes });
    render();
  }

  // Move focus d cards down (or up when negative).
  function move(d) {
    const list = cards();
    const i = list.findIndex((c) => c.it.line === ui.focus);
    const next = list[Math.min(Math.max(i + d, 0), list.length - 1)];
    if (!next) return;
    ui.focus = next.it.line;
    ui.preview = null;
    render(true);
  }

  function openRecord(path, key) {
    post({ cmd: "openRecord", path, key });
  }

  // ── events ─────────────────────────────────────────────────────────────────

  document.addEventListener("click", (e) => {
    const cardEl = e.target.closest(".card");
    const b = e.target.closest("button");

    // Clicking anywhere on a card focuses it.
    if (cardEl && +cardEl.dataset.line !== ui.focus) {
      ui.focus = +cardEl.dataset.line;
      if (ui.preview?.line !== ui.focus) ui.preview = null;
    }
    if (!b) return cardEl && render();

    const c = cardEl && find(+cardEl.dataset.line);
    if (b.dataset.act) act(c, b.dataset.act);
    else if (b.dataset.entry != null) act(c, ui.preview.action, b.dataset.entry);
    else if (b.hasAttribute("data-refresh")) {
      const box = b.closest(".extra");
      const pkg = box.querySelector("[data-pkg]").value.trim();
      const cpes = box.querySelector("[data-cpes]").value.split("\n").map((s) => s.trim()).filter(Boolean);
      act(c, "new", null, { pkg, cpes });
    }
    else if (b.hasAttribute("data-confirm")) confirm();
    else if (b.hasAttribute("data-cancel")) { ui.preview = null; render(); }
    else if (b.dataset.open) openRecord(b.dataset.open, b.dataset.key);
    else if (b.hasAttribute("data-curate")) post({ cmd: "curate", cve: b.closest(".rec").dataset.cve });
    else if (b.dataset.fold) { ui.open[`rec:${b.dataset.fold}`] = !ui.open[`rec:${b.dataset.fold}`]; render(); }
    else if (b.hasAttribute("data-reopen")) post({ cmd: "reopen", line: c.it.line });
    else if (b.dataset.filter) { ui.filter = b.dataset.filter; ui.preview = null; render(); }
    else if (b.dataset.cmd) post({ cmd: b.dataset.cmd });
  });

  // Remember which <details> are open across renders.
  document.addEventListener("toggle", (e) => {
    if (e.target.dataset?.id) ui.open[e.target.dataset.id] = e.target.open;
  }, true);

  document.addEventListener("keydown", (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey || !data) return;
    if (e.target.closest("input, textarea")) return;  // typing in the new-entry fields
    if ((e.key === "Enter" || e.key === " ") && e.target.closest("button, a, summary")) return;  // let focused controls work

    const c = find(ui.focus);
    if (e.key === "j") move(1);
    else if (e.key === "k") move(-1);
    else if (e.key === "Enter" || e.key === "y") {
      if (ui.preview?.result && ui.preview.line === ui.focus) confirm();
      else if (e.key === "Enter" && c) act(c, SUGGESTED[c.it.suggest]);
    }
    else if (KEYS[e.key]) act(c, KEYS[e.key]);
    else if (e.key === "Escape") { ui.preview = null; render(); }
    else if (e.key === "o" && c && recordPath(c.r)) openRecord(recordPath(c.r), c.it.key);
    else return;
    e.preventDefault();
  });

  // Messages from extension.js.
  window.addEventListener("message", ({ data: m }) => {
    if (m.type === "data") {
      data = { ...m, records: m.report.records };
      render();

    } else if (m.type === "preview" && ui.preview?.line === m.line && ui.preview.action === m.action) {
      Object.assign(ui.preview, { loading: false, result: m.result, diff: m.diff, error: m.error, candidates: m.candidates });
      render(true);

    } else if (m.type === "applied") {
      ui.busy = null;
      ui.preview = null;
      if (m.ok) {
        ui.recent.add(m.line);
        // Focus the next open card after this one, else the first open card.
        ui.focus = cards().find((c) => !c.it.done && c.it.line > m.line)?.it.line
          ?? cards().find((c) => !c.it.done)?.it.line ?? null;
      } else {
        ui.errors[m.line] = m.error;
      }
      render(true);
    }
  });

  render();
  post({ cmd: "ready" });
})();
