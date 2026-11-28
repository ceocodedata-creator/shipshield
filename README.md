# ShipShield

A pre-launch security scan for apps built with AI tools (Lovable, Bolt, v0, Cursor, Claude Code). One file, no dependencies, runs on your own project folder.

```
npx @codedata5/shipshield .   # scan the current folder (or install it: npm i -g @codedata5/shipshield, then run shipshield .)
node shipshield.mjs ./my-app --out report.md
```

It catches the mistakes that get AI-built apps hacked in their first week:

| Check | Severity |
|---|---|
| Live Stripe / OpenAI / Anthropic / AWS / GitHub keys in code, especially code that ships to the browser | critical |
| Supabase `service_role` key anywhere outside local `.env` | critical |
| Firebase rules with `if true` or still in test mode | critical / high |
| `.env` committed to git, or not in `.gitignore` | critical / high |
| Supabase tables without Row Level Security; `using (true)` policies | high / medium |
| Stripe webhooks that never verify the signature | high |
| Secrets in `NEXT_PUBLIC_` / `VITE_` / `REACT_APP_` / `EXPO_PUBLIC_` variables | high |
| SQL built from strings, `eval()` on request data, JWTs signed with a literal secret | high |
| Wildcard CORS with credentials, debug mode on | medium |

Exit code: 2 if anything critical, 1 if anything high, 0 otherwise, so it can gate CI.

**Limits:** it reads code, it doesn't attack your running app. It can't prove your auth logic or API access control is right. For that, get a human review (that's the paid audit).

**Tested:** `node test.mjs` builds a broken demo app (16 planted issue types) and a clean twin. All planted issues are caught; the clean app scores 100 with zero findings. Also run read-only on 6 real projects to tune out false positives.

Licence: MIT.

**Ignoring findings:** add a `.shipshieldignore` file with one path prefix per line (e.g. `test/fixtures/`), or put `shipshield-ignore` in a comment on the flagged line.

Repo: https://github.com/ceocodedata-creator/shipshield · npm: https://www.npmjs.com/package/@codedata5/shipshield
