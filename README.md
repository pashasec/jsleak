# jsleak

**Extract hardcoded secrets and hidden endpoints from a target's JavaScript.** Bug-bounty-focused recon: point it at a host, get back AWS keys, Slack webhooks, Stripe live secrets, internal API paths, S3/GCS/Firebase URLs - sorted by severity, deduped, and ready for the next step in your workflow.

```
jsleak https://target.example.com --format markdown -o report.md
```

## Why

After subdomain enumeration the next thing every serious bug bounty hunter does is read the target's JavaScript. That's where credentials end up by accident: a contractor commits `STRIPE_KEY=sk_live_...` into a config bundle, a Next.js build leaks a `.js.map` with original variable names, a webpack runtime references chunks that were never meant to be public.

`jsleak` automates that step. It fetches the HTML, every linked `<script src>`, every inline script, all webpack chunks it can find by walking the runtime, and (when exposed) the `.js.map` sourcemaps. It then runs ~40 high-signal patterns + entropy and known-noise filters against the combined text and prints a severity-ranked report.

## Features

- ~40 secret patterns: AWS, GCP, Azure, Slack (tokens + webhooks), Stripe, GitHub PATs (classic + fine-grained), SendGrid, Twilio, Mailgun, Mailchimp, Square, Braintree, Heroku, NPM, OpenAI, Anthropic, Discord (tokens + webhooks), PEM private keys, embedded basic-auth URLs, JWTs.
- Endpoint discovery: `/api/*`, `/internal/*`, `/admin/*`, GraphQL endpoints, S3 / GCS / Azure Blob URLs, WebSocket endpoints, Firebase Realtime DB URLs.
- Webpack chunk walker: detects the `"static/js/" + e + "." + n + ".chunk.js"` pattern and fetches discovered chunks.
- Sourcemap follower: if `//# sourceMappingURL=` is present, the map is fetched and scanned (often a goldmine of un-minified strings).
- Entropy filter on generic patterns (kills the "any 40-char base64 is an AWS secret" false-positive class).
- Built-in noise filter: AWS docs example `AKIAIOSFODNN7EXAMPLE`, Stripe `pk_test_/sk_test_`, `YOUR_KEY_HERE`, `EXAMPLE`, `PLACEHOLDER`, etc.
- Scope discipline: defaults to same registrable domain; `--scope REGEX` for surgical bug-bounty scope.
- Three output formats: terminal table (ANSI-colored when on a TTY, plain ASCII otherwise), JSONL (pipe-friendly), Markdown report (great PoC attachment).
- CI gate: `--fail-on high` returns non-zero on any HIGH finding.

## Install

```bash
pip install -e .
# or
pip install -r requirements.txt
python -m jsleak.cli https://target.example.com
```

Python 3.9+.

## Usage

```bash
# Single target.
jsleak https://target.example.com

# List of targets (e.g. output of a subdomain enumerator).
jsleak -i live-hosts.txt --format jsonl -o jsleak.jsonl

# Pipe.
cat live-hosts.txt | jsleak -i - --format markdown -o report.md

# Strict scope - only URLs matching the regex are fetched.
jsleak https://app.example.com --scope "(app|api|cdn)\.example\.com"

# Tune concurrency / timeouts.
jsleak https://target.example.com -c 16 -t 20 --max-assets 500

# CI gate - non-zero exit if any HIGH severity finding.
jsleak -i hosts.txt --fail-on high --no-banner --format jsonl -o out.jsonl
```

## Output sample (table)

```
+----------+---------------------+--------------------------------------+------------------------------+
| SEVERITY | NAME                | VALUE                                | SOURCE                       |
+----------+---------------------+--------------------------------------+------------------------------+
| HIGH     | slack_webhook       | https://hooks.slack.com/services/... | https://x.example.com/app.js |
| HIGH     | aws_access_key_id   | AKIA...XYZ4                          | https://x.example.com/app.js |
| MEDIUM   | jwt                 | eyJhbGciOi...w5c                     | https://x.example.com/app.js |
| INFO     | api_path            | /api/v2/internal/users               | https://x.example.com/app.js |
| INFO     | s3_bucket_url       | https://uploads.example.s3.amazon... | https://x.example.com/app.js |
+----------+---------------------+--------------------------------------+------------------------------+
```

JSONL is one finding per line - easy to `jq` and feed into the next tool.

## Bug bounty workflow

```
subfinder -d target.com | httpx -silent > live.txt
jsleak -i live.txt --fail-on high --format markdown -o jsleak.md
# triage HIGH findings, validate, write report
```

## What is and is not a vuln

- **HIGH and you found it**: AWS Secret Access Key, Slack webhook, Stripe `sk_live_*`, GitHub PAT, PEM private key, SendGrid key, OpenAI/Anthropic key, basic-auth-in-URL. Validate (curl test on a noop endpoint) and report.
- **Needs context**: Google API key (`AIza...`) - check which APIs are enabled and whether HTTP referrer restrictions are applied. Firebase URL - test `/.json` for open read. Mapbox `pk.eyJ...` - usually fine, sometimes scoped to allow billing abuse.
- **Not a vuln (filtered by default)**: Stripe `pk_test_`/`sk_test_`, `AKIAIOSFODNN7EXAMPLE`, anything with `YOUR_KEY_HERE`/`EXAMPLE`/`PLACEHOLDER`.

## Limitations (honest)

- Apps that load JS via dynamic `import()` with computed paths cannot be fully crawled without a real browser. `jsleak` walks webpack chunks but does not execute JS.
- The "same registrable domain" check is a cheap split-on-dot; for `co.uk`/`com.br` style TLDs it over-restricts. Use `--scope REGEX` if you need precision.
- Per-asset response size is capped at 10 MB.

## Authorized use only

This is a recon tool for bug bounty programs and authorized penetration tests. Crawling targets you do not have permission to test may be illegal in your jurisdiction. You are responsible for staying in scope.

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT.
