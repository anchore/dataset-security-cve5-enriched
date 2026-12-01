// Opens reconcile-*.toml reports as a card view (media/view.js).
// The view never edits anything itself: every record edit is done by ../apply.py.
const vscode = require("vscode");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const { execFile } = require("child_process");
const { parse, DONE } = require("./parse");

const APPLY = path.join(__dirname, "..", "apply.py");
const cfg = () => vscode.workspace.getConfiguration("reconcile");
const repo = () => cfg().get("enrichedRepo").replace(/^~(?=\/|$)/, os.homedir());

// ── running commands ─────────────────────────────────────────────────────────

// Run a command; never throws. ok is false on a non-zero exit.
function sh(cmd, args, env) {
  const opts = { env: { ...process.env, ...env }, maxBuffer: 1 << 24 };
  return new Promise((resolve) =>
    execFile(cmd, args, opts, (err, stdout, stderr) => resolve({ ok: !err, out: `${stdout}${stderr}`.trim() })));
}

// Run apply.py. Its last line is `RESULT {json}`; everything else is text to show the user.
async function apply(args) {
  const env = { ENRICHED: repo(), PATH: `/usr/local/bin:/opt/homebrew/bin:${process.env.PATH}` };
  const r = await sh(cfg().get("python"), [APPLY, ...args], env);

  const lines = r.out.split("\n");
  const at = lines.findLastIndex((l) => l.startsWith("RESULT "));
  let result = null;
  if (at >= 0) {
    try { result = JSON.parse(lines[at].slice(7)); } catch { /* shown as text below */ }
  }

  const text = lines.filter((_, i) => i !== at).join("\n");
  const ok = r.ok && result?.ok !== false;
  const error = ok ? null : text.replace(/^apply: /, "") || "apply.py failed";
  return { ok, result, text, error };
}

// ── opening a record ─────────────────────────────────────────────────────────

// Open an enriched record next to the cards. With key "vendor:product", jump to that CPE,
// else to the affected entry named after the product, else to "affected".
// cardsColumn: the column the cards are in. The record goes in another open column if there is one,
// so clicking again reuses it instead of opening a third.
async function openRecord(p, key, cardsColumn) {
  if (!p) return;
  const abs = path.isAbsolute(p) ? p : path.join(repo(), p);
  const doc = await vscode.workspace.openTextDocument(abs);
  const text = doc.getText();
  const [vendor, product] = String(key || "").split(":");

  let at = product ? text.indexOf(`:${vendor}:${product}:`) : -1;

  // CPE product "configuration_as_code" also finds "Jenkins Configuration as Code Plugin"
  const loose = product && product.split(/[^a-z0-9]+/i).filter(Boolean).join("[^a-z0-9]+");
  if (at < 0 && loose) at = text.search(new RegExp(`"product": "[^"]*${loose}`, "i"));

  if (at < 0) at = text.indexOf('"affected"');

  const pos = doc.positionAt(Math.max(at, 0));
  const other = vscode.window.tabGroups.all.find((g) => g.viewColumn !== cardsColumn);
  await vscode.window.showTextDocument(doc, {
    viewColumn: other ? other.viewColumn : vscode.ViewColumn.Beside,
    preview: false,
    selection: new vscode.Range(pos.line, 0, pos.line, 0),
  });
}

// Remove the last DECISIONS.md line apply.py wrote for this card (CVE from the block header, key from the line).
function dropDecision(lines, n, line) {
  const key = (line.match(/^"([^"]+)"/) || [])[1];
  const cve = (lines.slice(0, n).reverse().find((l) => l.startsWith("# ─── ")) || "").match(/CVE-\d+-\d+/)?.[0];
  const f = path.join(repo(), "DECISIONS.md");
  if (!key || !cve || !fs.existsSync(f)) return;
  const dec = fs.readFileSync(f, "utf8").split("\n");
  const at = dec.findLastIndex((l) => l.startsWith(`- ${cve} \`${key}\`:`));
  if (at >= 0) {
    dec.splice(at, 1);
    fs.writeFileSync(f, dec.join("\n"));
  }
}

// ── the card editor ──────────────────────────────────────────────────────────

class ReportEditor {
  constructor(ctx) { this.ctx = ctx; }

  resolveCustomTextEditor(document, panel) {
    const file = document.fileName;
    const w = panel.webview;
    this.setHtml(w);

    // Parse the report, and mark each record whose enriched file has no CPEs yet (not curated there).
    const read = () => {
      const report = parse(fs.readFileSync(file, "utf8"));
      for (const r of report.records) {
        const rel = (String(r.evidence.record || "").match(/data\/\S+\.json/) || [])[0];
        try {
          const affected = JSON.parse(fs.readFileSync(path.join(repo(), rel), "utf8")).containers.cna.affected || [];
          r.curated = affected.some((e) => (e.cpes || []).length);
        } catch { /* no file on this branch: leave curated unset */ }
      }
      return report;
    };

    // Send the parsed report and the enriched branch to the view.
    const send = async () => {
      const branch = (await sh("git", ["-C", repo(), "branch", "--show-current"])).out || "?";
      await w.postMessage({ type: "data", file: path.basename(file), report: read(), branch });
    };

    // The report must still say what the card showed, or we'd edit the wrong CPE.
    const still = (m) => read().records
      .find((r) => r.cve === m.cve)?.items
      .find((i) => i.line === m.line && i.key === m.key && !i.done);
    const changed = "The report changed under this card; refreshed it.";

    // m.entry is set when the user picked an entry after a "which entry?" refusal.
    const args = (m, action) => [
      file, String(m.line + 1), action, "--cve", m.cve, "--key", m.key,
      ...(m.entry != null ? ["--entry", String(m.entry)] : []),
      ...(m.pkg ? ["--package", m.pkg] : []),
      ...(m.cpes || []).flatMap((c) => ["--cpe", c]),
    ];

    const onMessage = async (m) => {
      if (document.isDirty && ["preview", "apply", "skipAll", "reopen", "curate"].includes(m.cmd)) await document.save();

      switch (m.cmd) {
        case "ready":
          return send();

        case "openRecord":
          return openRecord(m.path, m.key, panel.viewColumn);

        case "openText":
          return vscode.commands.executeCommand("vscode.openWith", document.uri, "default");

        // Dry run: show the diff apply.py would make.
        case "preview": {
          const reply = (o) => w.postMessage({ type: "preview", line: m.line, action: m.action, ...o });
          if (!still(m)) {
            await send();
            return reply({ error: changed });
          }
          const r = await apply([...args(m, m.action), "--dry-run"]);
          if (r.ok) return reply({ result: r.result || {}, diff: r.text });
          // candidates: the entries apply.py could put the CPE in, for the "pick an entry" buttons
          return reply({ error: r.error, candidates: r.result?.candidates || [] });
        }

        // The real thing: edit the record and mark the line done.
        case "apply": {
          if (!still(m)) {
            await send();
            return w.postMessage({ type: "applied", line: m.line, ok: false, error: changed });
          }
          const r = await apply(args(m, m.action));
          await send();
          await w.postMessage({ type: "applied", line: m.line, ok: r.ok, error: r.error });
          // Open the record whenever it changed; a skip changes it only when it brought in our curation.
          if (r.ok && r.result?.diff) await openRecord(r.result.path, m.key, panel.viewColumn);
          if (r.ok && r.result?.note) vscode.window.setStatusBarMessage(`Reconcile: ${r.result.note}`, 6000);
          return;
        }

        // Copy our TOML curation into one record, without touching any card.
        case "curate": {
          const r = await apply([file, "0", "curate", "--cve", m.cve]);
          await send();
          if (!r.ok) return vscode.window.showErrorMessage(r.error);
          if (r.result?.diff) await openRecord(r.result.path, null, panel.viewColumn);
          return vscode.window.setStatusBarMessage(`Reconcile: ${r.result?.note || "nothing to bring in"}`, 6000);
        }

        case "skipAll": {
          const r = await apply([file, "0", "skip-all"]);
          await send();
          if (r.ok) return vscode.window.setStatusBarMessage(`Reconcile: ${r.text}`, 4000);
          return vscode.window.showErrorMessage(r.error);
        }

        // Un-marks the report line and drops its DECISIONS.md line; a record edit stays until reverted in git.
        case "reopen": {
          const lines = fs.readFileSync(file, "utf8").split("\n");
          const d = DONE.exec(lines[m.line] || "");
          if (d) {
            lines[m.line] = d[2];
            fs.writeFileSync(file, lines.join("\n"));
            dropDecision(lines, m.line, d[2]);
          }
          return send();
        }
      }
    };

    const subs = [
      vscode.workspace.onDidChangeTextDocument((e) => e.document === document && send()),
      w.onDidReceiveMessage(onMessage),
    ];
    panel.onDidDispose(() => subs.forEach((s) => s.dispose()));
  }

  // The webview page: just a root div plus view.css and view.js.
  setHtml(w) {
    const media = vscode.Uri.joinPath(this.ctx.extensionUri, "media");
    w.options = { enableScripts: true, localResourceRoots: [media] };
    const nonce = crypto.randomBytes(16).toString("hex");
    const src = (f) => w.asWebviewUri(vscode.Uri.joinPath(media, f));
    const csp = `default-src 'none'; style-src ${w.cspSource}; script-src 'nonce-${nonce}';`;
    w.html = `<!doctype html><html><head><meta charset="utf-8">
      <meta http-equiv="Content-Security-Policy" content="${csp}">
      <link rel="stylesheet" href="${src("view.css")}"></head>
      <body><div id="app"></div><script nonce="${nonce}" src="${src("view.js")}"></script></body></html>`;
  }
}

function activate(ctx) {
  const openWith = (viewType) => (uri) =>
    vscode.commands.executeCommand("vscode.openWith", uri ?? vscode.window.activeTextEditor?.document.uri, viewType);

  ctx.subscriptions.push(
    vscode.window.registerCustomEditorProvider("reconcile.report", new ReportEditor(ctx),
      { webviewOptions: { retainContextWhenHidden: true } }),
    vscode.commands.registerCommand("reconcile.openAsText", openWith("default")),
    vscode.commands.registerCommand("reconcile.openAsCards", openWith("reconcile.report")),
  );
}

module.exports = { activate, deactivate() {} };
