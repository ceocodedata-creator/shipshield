#!/usr/bin/env node
// ShipShield: a pre-launch security scan for AI-built ("vibe-coded") apps. Zero dependencies.
// Scans YOUR OWN project folder (source + build output) for the mistakes that most often get these apps hacked:
// leaked keys, Supabase tables without RLS, open Firebase rules, unverified Stripe webhooks, public env vars holding secrets.
// Usage: node shipshield.mjs [project-dir] [--json] [--out report.md]
import { readdirSync, readFileSync, statSync, existsSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";

const args = process.argv.slice(2);
const root = path.resolve(args.find(a => !a.startsWith("--")) || ".");
const asJson = args.includes("--json");
const outIdx = args.indexOf("--out"); const outFile = outIdx >= 0 ? args[outIdx + 1] : null;
const VERSION = "0.1.0";

const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", "__pycache__", ".gradle", "target", "Pods", ".idea", ".vscode", "coverage", ".turbo", ".cache"]);
const TEXT_EXT = /\.(m?[jt]sx?|cjs|vue|svelte|astro|html?|json|ya?ml|toml|env.*|py|rb|php|go|java|kt|cs|sql|rules|txt|md|properties|ini|cfg|conf|sh|ps1)$/i;
const MAX_BYTES = 2_000_000;
const CLIENT_HINT = /(^|[\\/])(src[\\/](app|pages|components|client|lib|hooks)|public|static|dist|build|out|\.next[\\/]static|www|assets)([\\/]|$)/i;
const SEV = { critical: 30, high: 15, medium: 6, low: 2, info: 0 };

const findings = [];
// .shipshieldignore: one path prefix per line (relative to the project root); "#" starts a comment.
const IGNORE = existsSync(path.join(root, ".shipshieldignore")) ? readFileSync(path.join(root, ".shipshieldignore"), "utf8").split(/\r?\n/).map(l => l.replace(/#.*/, "").trim().replace(/\\/g, "/")).filter(Boolean) : [];
const ignored = rel => IGNORE.some(p => rel === p || rel.startsWith(p.endsWith("/") ? p : p + "/"));
let sawSupabase = existsSync(path.join(root, "supabase"));
const lineHasIgnore = (file, line) => { try { return /shipshield-ignore/.test(readFileSync(file, "utf8").split("\n")[line - 1] || ""); } catch { return false; } };
const add = (id, severity, file, line, title, detail, fix) => lineHasIgnore(file, line) ? null : findings.push({ id, severity, file: path.relative(root, file).replace(/\\/g, "/"), line, title, detail, fix });
const mask = s => s.length <= 8 ? "****" : s.slice(0, 6) + "…" + "*".repeat(6);

function* walk(dir) {
  let entries; try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) yield* walk(p); }
    else if (e.isFile() && (TEXT_EXT.test(e.name) || /^\.env/.test(e.name) || e.name === "Dockerfile")) {
      try { if (statSync(p).size <= MAX_BYTES) yield p; } catch {}
    }
  }
}
const lineOf = (text, idx) => text.slice(0, idx).split("\n").length;
const isPlaceholder = v => /^(x+|\*+|your[_-]|<|\$\{|changeme|example|placeholder|test|dummy|redacted|sk_live_x+|\.\.\.)/i.test(v) || /(your|example|xxxx|placeholder)/i.test(v);

// ---- secret patterns ----
const SECRETS = [
  { id: "stripe-secret", re: /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/g, sev: "critical", title: "Live Stripe secret key", fix: "Roll the key in the Stripe dashboard now, then keep it only in server-side env vars." },
  { id: "stripe-test-secret", re: /\bsk_test_[0-9a-zA-Z]{20,}\b/g, sev: "medium", title: "Stripe test secret key", fix: "Move it to a server-side env var; test keys still let anyone create objects in your account." },
  { id: "anthropic-key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, sev: "critical", title: "Anthropic API key", fix: "Revoke it in the Console and call the API only from your server." },
  { id: "openai-key", re: /\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b/g, sev: "critical", title: "OpenAI-style API key", fix: "Revoke it and proxy model calls through your backend." },
  { id: "aws-access-key", re: /\bAKIA[0-9A-Z]{16}\b/g, sev: "critical", title: "AWS access key ID", fix: "Deactivate the key in IAM and use a role or server-side secret store." },
  { id: "github-token", re: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g, sev: "critical", title: "GitHub token", fix: "Revoke it under GitHub → Settings → Developer settings." },
  { id: "slack-token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, sev: "high", title: "Slack token", fix: "Revoke it and store it server-side." },
  { id: "private-key", re: /-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, sev: "critical", title: "Private key in the project", fix: "Remove it from the repo and history, rotate it, load it from a secret store." },
  { id: "google-api-key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, sev: "low", title: "Google API key", fix: "Browser keys are public by design: restrict this key by HTTP referrer and API in Google Cloud Console." },
];
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g;
const GENERIC_RE = /\b(password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|jwt[_-]?secret)\b\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi;
const PUBLIC_ENV_RE = /\b(NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_[A-Z0-9_]*(SECRET|SERVICE_ROLE|PRIVATE|STRIPE_SK|SECRET_KEY|ADMIN|PASSWORD)[A-Z0-9_]*\b/g;

const sqlFiles = [], tables = new Map(), rlsOn = new Set();
let filesScanned = 0;

for (const file of walk(root)) {
  let text; try { text = readFileSync(file, "utf8"); } catch { continue; }
  filesScanned++;
  const rel = path.relative(root, file);
  if (ignored(rel.replace(/\\/g, "/"))) continue;
  if (/supabase/i.test(text)) sawSupabase = true;
  const base = path.basename(file);
  const isEnv = /^\.env/.test(base);
  const isClient = CLIENT_HINT.test(rel) || /\.(html?|vue|svelte|jsx|tsx)$/i.test(base);
  const isDoc = /\.(md|txt)$/i.test(base);

  for (const s of SECRETS) {
    for (const m of text.matchAll(s.re)) {
      if (isPlaceholder(m[0])) continue;
      let sev = s.sev;
      if (isEnv && sev !== "low") sev = "info"; // a key in a local .env is normal; the .env checks below cover leaks
      if (isDoc && sev === "critical") sev = "high";
      if (s.id === "google-api-key" && !isClient) continue;
      add(s.id, sev, file, lineOf(text, m.index), s.title + (isEnv ? " (in a local .env file)" : ""), `Found ${mask(m[0])}${isClient ? " in code that ships to the browser" : ""}.`, s.fix);
    }
  }
  for (const m of text.matchAll(JWT_RE)) {
    try {
      const payload = JSON.parse(Buffer.from(m[0].split(".")[1].replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
      if (payload.role === "service_role") {
        add("supabase-service-role", isEnv ? "info" : "critical", file, lineOf(text, m.index), "Supabase service_role key" + (isEnv ? " (in a local .env file)" : ""),
          `The service_role key bypasses every Row Level Security policy${isClient ? " and this file ships to the browser" : ""}.`, "Use the anon key in the client. Keep service_role only in server code or edge functions, and rotate it in Supabase → Settings → API.");
      }
    } catch {}
  }
  if (!isEnv && !isDoc) for (const m of text.matchAll(GENERIC_RE)) {
    if (isPlaceholder(m[2]) || /process\.env|os\.environ|getenv|import\.meta\.env/.test(m[2])) continue;
    add("hardcoded-secret", "high", file, lineOf(text, m.index), `Hard-coded ${m[1]}`, `\`${m[1]}\` is set to a literal value (${mask(m[2])}).`, "Read it from an environment variable or secret manager instead.");
  }
  if (!isDoc) for (const m of text.matchAll(PUBLIC_ENV_RE)) {
    add("public-env-secret", "high", file, lineOf(text, m.index), "Secret exposed through a public env var", `\`${m[0]}\`: variables with this prefix are bundled into the browser build.`, "Rename it without the public prefix and read it only on the server.");
  }

  // Firebase rules
  if (/firestore\.rules|storage\.rules|database\.rules\.json/i.test(base)) {
    const open = text.match(/allow\s+(read|write|read,\s*write|write,\s*read)\s*:\s*if\s+true\s*;?/i) || text.match(/"\.(read|write)"\s*:\s*true/);
    if (open) add("firebase-open-rules", "critical", file, lineOf(text, open.index), "Firebase rules allow anyone to read or write", `\`${open[0].trim()}\` lets anyone on the internet access this data.`, "Require auth (request.auth != null) and check ownership (request.auth.uid == resource.data.uid).");
    const dated = text.match(/request\.time\s*<\s*timestamp\.date\(/);
    if (dated) add("firebase-test-mode", "high", file, lineOf(text, dated.index), "Firebase rules still in test mode", "Test-mode rules are open until a date, then lock everyone out.", "Write real rules before launch.");
  }
  // SQL / Supabase RLS
  if (/\.sql$/i.test(base)) {
    sqlFiles.push(file);
    for (const m of text.matchAll(/create\s+table\s+(if\s+not\s+exists\s+)?([\w."]+)/gi)) {
      const name = m[2].replace(/"/g, "").replace(/^public\./i, "").toLowerCase();
      if (!tables.has(name)) tables.set(name, { file, line: lineOf(text, m.index) });
    }
    for (const m of text.matchAll(/alter\s+table\s+(only\s+)?([\w."]+)\s+enable\s+row\s+level\s+security/gi)) rlsOn.add(m[2].replace(/"/g, "").replace(/^public\./i, "").toLowerCase());
    for (const m of text.matchAll(/create\s+policy[\s\S]{0,300}?using\s*\(\s*true\s*\)/gi))
      add("rls-policy-true", "medium", file, lineOf(text, m.index), "RLS policy that allows every row", "`using (true)` makes the policy match every row for its role.", "Restrict it, e.g. using (auth.uid() = user_id).");
  }
  // Stripe webhook without signature verification
  if (/stripe/i.test(text) && /webhook/i.test(text) && /(\.type\s*===?\s*["'`](checkout|payment_intent|customer|invoice)|event\.type|event\[["']type["']\])/.test(text)
      && !/constructEvent|construct_event|verifyHeader|Webhook\.construct|webhooks\.constructEventAsync|ConstructEvent/i.test(text)) {
    add("stripe-webhook-unverified", "high", file, 1, "Stripe webhook without signature check", "This handler reads Stripe events but never verifies the Stripe-Signature header, so anyone can fake a 'payment succeeded' event.", "Use stripe.webhooks.constructEvent(rawBody, sig, endpointSecret) and reject on failure.");
  }
  // CORS wildcard with credentials
  if (/(origin\s*:\s*["'`]\*["'`]|Access-Control-Allow-Origin["'`]?\s*[,:]\s*["'`]\*)/i.test(text) && /credentials\s*:\s*true|Allow-Credentials["'`]?\s*[,:]\s*["'`]?true/i.test(text)) {
    const i = text.search(/origin\s*:\s*["'`]\*|Access-Control-Allow-Origin/i);
    add("cors-wildcard-credentials", "medium", file, lineOf(text, i), "CORS allows any origin with credentials", "A wildcard origin plus credentials lets other sites make logged-in requests.", "List your real origins explicitly.");
  }
  // Debug mode in production code
  for (const m of text.matchAll(/^\s*DEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True/gm))
    add("debug-mode", "medium", file, lineOf(text, m.index), "Debug mode switched on", "Debug mode leaks stack traces and, in Flask, an interactive console.", "Drive it from an env var that is off in production.");
  // SQL built from strings
  for (const m of text.matchAll(/(query|execute|raw|exec)\s*\(\s*(`[^`]*\$\{[^`]*`|["'](SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+|f["'](SELECT|INSERT|UPDATE|DELETE)[^"']*\{)/gi)) {
    if (/^`/.test(m[2]) && !/(select|insert|update|delete)\s/i.test(m[2])) continue;
    const stmt = text.slice(m.index, m.index + 400).split("\n").slice(0, 3).join("\n");
    // Parameters passed after the SQL string (", (a, b)" / ", [x]" / ", tuple(xs)") mean values are bound; only identifiers are dynamic.
    const parameterised = /["'`]\s*,\s*[\w\[(*]/.test(stmt);
    if (parameterised) add("sql-dynamic-identifier", "low", file, lineOf(text, m.index), "Dynamic column or table names in SQL", "Values are parameterised, but part of the SQL text is built at runtime.", "Make sure every interpolated name comes from a fixed allow-list, never from user input.");
    else add("sql-injection", "high", file, lineOf(text, m.index), "SQL built by string concatenation", "User input inside the SQL string can rewrite the query.", "Use parameterised queries ($1 / ? placeholders) or the ORM's query builder.");
  }
  // JWT signed with a literal secret
  for (const m of text.matchAll(/jwt\.sign\([^)]*?,\s*["'`]([^"'`]{1,64})["'`]/g))
    add("jwt-literal-secret", "high", file, lineOf(text, m.index), "JWT signed with a hard-coded secret", `Anyone who reads this code can forge logins (secret ${mask(m[1])}).`, "Load a long random secret from an env var.");
  // eval on dynamic input
  for (const m of text.matchAll(/\beval\s*\(\s*(req\.|request\.|params|query|body|input|data)/g))
    add("eval-input", "high", file, lineOf(text, m.index), "eval() on request data", "Running request data as code is remote code execution.", "Parse the data (JSON.parse) instead of evaluating it.");
}

// RLS: tables created but never secured
if (tables.size && sawSupabase) for (const [name, at] of tables) {
  if (/^(schema_migrations|_prisma_migrations|migrations)$/.test(name)) continue;
  if (!rlsOn.has(name)) add("supabase-rls-missing", "high", at.file, at.line, `Table "${name}" has no Row Level Security`,
    "In Supabase, a table without RLS can be read and written by anyone holding your public anon key.", `Add: alter table ${name} enable row level security; then write policies for each role.`);
}

// .env hygiene
const envFiles = readdirSync(root).filter(f => /^\.env(\..+)?$/.test(f) && !/\.(example|sample|template)$/.test(f));
const gitignore = existsSync(path.join(root, ".gitignore")) ? readFileSync(path.join(root, ".gitignore"), "utf8") : "";
let tracked = [];
try { tracked = execFileSync("git", ["-C", root, "ls-files", "--", ".env", ".env.*"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(f => f && !/\.(example|sample|template)$/.test(f)); } catch {}
for (const f of tracked) add("env-committed", "critical", path.join(root, f), 1, `${f} is committed to git`, "Everything in this file is in your git history and on any remote you pushed to.", `git rm --cached ${f}, add it to .gitignore, and rotate every key that was in it.`);
let isRepo = false; try { execFileSync("git", ["-C", root, "rev-parse", "--is-inside-work-tree"], { stdio: "ignore" }); isRepo = true; } catch {}
if (envFiles.length && !/^\s*\.env/m.test(gitignore)) add("env-not-ignored", isRepo ? "high" : "medium", path.join(root, envFiles[0]), 1, ".env is not in .gitignore", "The next `git add .` publishes your secrets.", "Add `.env*` (and `!.env.example`) to .gitignore.");

// ---- report ----
const order = ["critical", "high", "medium", "low", "info"];
findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity) || a.file.localeCompare(b.file) || a.line - b.line);
const counted = findings.filter(f => f.severity !== "info");
const score = Math.max(0, 100 - counted.reduce((s, f) => s + SEV[f.severity], 0));
const grade = counted.some(f => f.severity === "critical") ? "F" : score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : "D";
const by = Object.fromEntries(order.map(s => [s, findings.filter(f => f.severity === s).length]));

if (asJson) { console.log(JSON.stringify({ version: VERSION, root, filesScanned, score, grade, counts: by, findings }, null, 2)); }
else {
  let md = `# ShipShield report\n\n**Project:** \`${path.basename(root)}\` · **Files scanned:** ${filesScanned} · **Score:** ${score}/100 · **Grade:** ${grade}\n\n`;
  md += `| Critical | High | Medium | Low | Info |\n|---|---|---|---|---|\n| ${by.critical} | ${by.high} | ${by.medium} | ${by.low} | ${by.info} |\n\n`;
  if (!findings.length) md += "No issues found by the automated checks. Automated checks can't prove an app is safe: auth logic, access control on your API routes and business rules still need a human review.\n";
  for (const f of findings) md += `### [${f.severity.toUpperCase()}] ${f.title}\n\`${f.file}:${f.line}\` · check \`${f.id}\`\n\n${f.detail}\n\n**Fix:** ${f.fix}\n\n`;
  md += `---\nShipShield ${VERSION} checks for leaked keys, Supabase RLS gaps, open Firebase rules, unverified Stripe webhooks, public env vars, CORS, debug mode, SQL concatenation and hard-coded JWT secrets. It does not test your running app, your auth flows or your API's access control.\n`;
  if (outFile) { writeFileSync(outFile, md); }
  const c = { critical: "\x1b[31m", high: "\x1b[91m", medium: "\x1b[33m", low: "\x1b[36m", info: "\x1b[90m" }, r = "\x1b[0m";
  console.log(`\nShipShield ${VERSION} · ${filesScanned} files · score ${score}/100 · grade ${grade}`);
  console.log(order.map(s => `${c[s]}${by[s]} ${s}${r}`).join("  "));
  for (const f of findings) console.log(`${c[f.severity]}[${f.severity}]${r} ${f.title}\n   ${f.file}:${f.line}\n   fix: ${f.fix}`);
  if (outFile) console.log(`\nReport written to ${outFile}`);
}
process.exitCode = counted.some(f => f.severity === "critical") ? 2 : counted.some(f => f.severity === "high") ? 1 : 0;
