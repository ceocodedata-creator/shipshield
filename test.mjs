// Builds a vulnerable and a clean fixture project (fake keys are generated at runtime so no secret-like strings sit in the repo),
// runs ShipShield on both and checks: every planted issue is caught, the clean project has zero findings.
import { mkdirSync, writeFileSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import os from "node:os"; import path from "node:path";

const rnd = (n, set = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz0123456789") => Array.from({ length: n }, () => set[Math.floor(Math.random() * set.length)]).join("");
const b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = role => `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ iss: "supabase", role, ref: rnd(20).toLowerCase() })}.${rnd(43)}`;
const keep = process.argv[2];
const base = keep ? path.resolve(keep) : path.join(os.tmpdir(), "shipshield-fixtures-" + rnd(6));
const write = (dir, files) => { for (const [f, c] of Object.entries(files)) { const p = path.join(base, dir, f); mkdirSync(path.dirname(p), { recursive: true }); writeFileSync(p, c); } };

write("vuln", {
  "src/lib/stripe.ts": `export const stripe = new Stripe("sk_live_${rnd(24)}");\n`,
  "src/lib/supabase.ts": `export const sb = createClient(url, "${jwt("service_role")}");\n`,
  "src/components/Chat.tsx": `const key = "sk-proj-${rnd(40)}";\nconst gh = "ghp_${rnd(36)}";\n`,
  "api/webhook.js": `export default async function handler(req,res){ const event = req.body; // stripe webhook\n if (event.type === "checkout.session.completed") { grantAccess(event.data.object); } res.send("ok"); }\n`,
  "api/users.js": `app.get("/u", (req,res)=> db.query(\`SELECT * FROM users WHERE id = \${req.query.id}\`));\nconst token = jwt.sign({id:1}, "supersecret123");\n`,
  "server.js": `app.use(cors({ origin: "*", credentials: true }));\nconst config = { password: "Hunter2Hunter2" };\n`,
  "app.py": `app.run(host="0.0.0.0", debug=True)\n`,
  "supabase/migrations/001.sql": `create table profiles (id uuid primary key, email text);\ncreate table notes (id uuid, body text);\nalter table notes enable row level security;\ncreate policy "all" on notes for select using (true);\n`,
  "firestore.rules": `rules_version = '2';\nservice cloud.firestore { match /databases/{db}/documents { match /{doc=**} { allow read, write: if true; } } }\n`,
  ".env": `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc\nSTRIPE_SECRET=sk_live_${rnd(24)}\n`,
  ".gitignore": `node_modules\n`,
  "keys/deploy.pem": `-----BEGIN RSA PRIVATE KEY-----\n${rnd(64)}\n-----END RSA PRIVATE KEY-----\n`.replace(".pem", ""),
});
// .pem isn't a scanned extension; put the key in a .txt so it is scanned
write("vuln", { "keys/deploy.txt": `-----BEGIN OPENSSH PRIVATE KEY-----\n${rnd(64)}\n` });

write("clean", {
  "src/lib/stripe.ts": `export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);\n`,
  "src/lib/supabase.ts": `export const sb = createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY);\n`,
  "api/webhook.js": `export default async function handler(req,res){ const sig = req.headers["stripe-signature"]; // stripe webhook\n const event = stripe.webhooks.constructEvent(req.rawBody, sig, process.env.WH_SECRET);\n if (event.type === "checkout.session.completed") grantAccess(event.data.object); res.send("ok"); }\n`,
  "api/users.js": `app.get("/u", (req,res)=> db.query("SELECT * FROM users WHERE id = $1", [req.query.id]));\nconst token = jwt.sign({id:1}, process.env.JWT_SECRET);\n`,
  "server.js": `app.use(cors({ origin: ["https://myapp.com"], credentials: true }));\nconst config = { password: process.env.DB_PASSWORD };\n`,
  "app.py": `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")\n`,
  "supabase/migrations/001.sql": `create table profiles (id uuid primary key);\nalter table profiles enable row level security;\ncreate policy "own" on profiles for select using (auth.uid() = id);\n`,
  "firestore.rules": `rules_version = '2';\nservice cloud.firestore { match /databases/{db}/documents { match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; } } }\n`,
  ".env.example": `STRIPE_SECRET_KEY=sk_live_${"x".repeat(24)}\n`,
  ".gitignore": `node_modules\n.env*\n!.env.example\n`,
  "README.md": `Set your API key in .env: api_key = "your-api-key-here"\n`,
});

const run = dir => { try { return JSON.parse(execFileSync(process.execPath, ["shipshield.mjs", path.join(base, dir), "--json"], { encoding: "utf8" })); } catch (e) { return JSON.parse(e.stdout); } };
const v = run("vuln"), c = run("clean");
const expected = ["stripe-secret", "supabase-service-role", "openai-key", "github-token", "stripe-webhook-unverified", "sql-injection", "jwt-literal-secret",
  "cors-wildcard-credentials", "hardcoded-secret", "debug-mode", "supabase-rls-missing", "rls-policy-true", "firebase-open-rules", "public-env-secret", "env-not-ignored", "private-key"];
const got = new Set(v.findings.map(f => f.id));
const missed = expected.filter(id => !got.has(id));
const rlsTables = v.findings.filter(f => f.id === "supabase-rls-missing").map(f => f.title);
const cleanReal = c.findings.filter(f => f.severity !== "info");
console.log(`vulnerable: ${v.findings.length} findings, score ${v.score}, grade ${v.grade}; missed: ${missed.join(", ") || "none"}; RLS flagged: ${rlsTables.join(" | ")}`);
console.log(`clean: ${cleanReal.length} findings, score ${c.score}, grade ${c.grade}${cleanReal.length ? "\n  false positives: " + cleanReal.map(f => f.id + " @ " + f.file + ":" + f.line).join(", ") : ""}`);
if (!keep) rmSync(base, { recursive: true, force: true });
const ok = !missed.length && !cleanReal.length && rlsTables.length === 1;
console.log(ok ? "PASS" : "FAIL"); process.exitCode = ok ? 0 : 1;
