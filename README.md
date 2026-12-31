# secret-scrub

**Zero-dependency secret redaction for logs, errors and telemetry — for Node.js and Python.**

[![CI](https://github.com/nemesiseditzx/secret-scrub/actions/workflows/ci.yml/badge.svg)](https://github.com/nemesiseditzx/secret-scrub/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/secret-scrub.svg)](https://www.npmjs.com/package/secret-scrub)
[![PyPI](https://img.shields.io/pypi/v/secret-scrub.svg)](https://pypi.org/project/secret-scrub/)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#design-principles)

> Built by **Badhon EditzX** — [github.com/nemesiseditzx](https://github.com/nemesiseditzx)

Every logging pipeline eventually leaks a token. An API key ends up in an error message, a
connection string ends up in a stack trace, a password ends up in a debug line — and from there
it is shipped to a log aggregator, an error tracker, a support ticket, or an LLM prompt.

`secret-scrub` sits in front of those sinks and replaces credentials with safe placeholders
**before they leave your process**. It is one small library with **no dependencies** in either
runtime, the **same 46 built-in rules** in Node.js and Python, and **identical output** across
both (verified by a shared golden fixture).

```text
BEFORE   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-...
AFTER    Authorization: Bearer [REDACTED:jwt:59b647a4]

BEFORE   postgres://app:sup3rs3cr3t@db.internal:5432/prod
AFTER    postgres://app:[REDACTED:basic-auth-url:0c1f9a2b]@db.internal:5432/prod

BEFORE   ANTHROPIC_API_KEY=sk-ant-api03-An1Bd2Ce3Df4Gh5Ij6Kl7Mn8Op9Qr0St1Uv2Wx3Yz
AFTER    ANTHROPIC_API_KEY=[REDACTED:anthropic-key:c0b00664]
```

---

## Why

- **Leaks are the norm, not the exception.** Tokens show up in stack traces, request logs,
  retries, `console.log` debugging and crash reports.
- **Existing scrubbers are heavy.** Many need SDKs, network calls or a whole platform.
- **Logs are the last mile before AI.** The same pipeline that feeds your observability vendor
  often feeds an LLM. Scrubbing at the source protects every downstream sink at once.
- **You need to debug safely.** `secret-scrub` placeholders carry a short, stable fingerprint
  (`[REDACTED:github-token:620e24b6]`) — the same secret always maps to the same token, so you
  can correlate lines *without* ever seeing the secret again.

## What it catches

46 built-in rules across 12 categories — plus an entropy detector for unknown secrets:

| Category | Rules |
|---|---|
| AI providers | `anthropic-key`, `openai-key`, `openrouter-key`, `google-api-key`, `xai-key`, `groq-key`, `huggingface-token`, `perplexity-key`, `replicate-token` |
| Git & packages | `github-token`, `gitlab-token`, `npm-token`, `pypi-token`, `docker-token` |
| Cloud | `aws-access-key-id`, `aws-secret-access-key`, `digitalocean-token`, `netlify-token`, `databricks-token` |
| Payments | `stripe-key` |
| Chat & webhooks | `slack-token`, `slack-webhook`, `discord-token`, `discord-webhook`, `telegram-bot-token` |
| Auth & HTTP | `jwt`, `authorization-header`, `bearer-token`, `x-api-key-header`, `cookie-header`, `basic-auth-url`, `sentry-dsn` |
| Email & telecom | `sendgrid-key`, `mailgun-key`, `twilio-key` |
| SaaS | `linear-key`, `notion-token`, `supabase-token`, `shopify-token`, `atlassian-token`, `onepassword-token`, `grafana-token` |
| Keys | `private-key`, `private-key-partial` (PEM blocks, RSA/EC/OpenSSH/PGP) |
| Generic | `sensitive-kv` (`password=`, `token:`, `api_key=` …), `generic-entropy` (high-entropy token next to a secret-like keyword) |

The full list with examples is in [docs/PATTERNS.md](docs/PATTERNS.md).

## Quick start

### Node.js (18+, ESM, zero dependencies)

```bash
npm install secret-scrub
```

```js
import { redact, redactObject, redactError, createStreamScrubber } from 'secret-scrub';

const { text, findings } = redact('token leaked: ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78');
// text     → 'token leaked: [REDACTED:github-token:620e24b6]'
// findings → [{ type: 'github-token', line: 1, column: 15, hash: '620e24b6', ... }]

redactObject({ user: 'badhon', password: 'p@ssw0rd123' });
// → { user: 'badhon', password: '[REDACTED:sensitive-key:527ad704]' }

redactError(new Error('failed with ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78'));
// → { name: 'Error', message: 'failed with [REDACTED:github-token:620e24b6]', stack: '…redacted…' }
```

### Python (3.9+, stdlib only)

```bash
pip install secret-scrub
```

```python
from secret_scrub import redact, redact_object, redact_json

result = redact("token leaked: ghp_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78")
result.text      # 'token leaked: [REDACTED:github-token:620e24b6]'
result.findings  # [Finding(type='github-token', line=1, column=15, hash='620e24b6', ...)]

redact_object({"user": "badhon", "password": "p@ssw0rd123"})
# {'user': 'badhon', 'password': '[REDACTED:sensitive-key:527ad704]'}
```

### CLI

```bash
# Redact a file (or stdin) to stdout
secret-scrub app.log > safe.log

# Report findings, exit 1 when secrets are found (CI gate)
secret-scrub --check app.log

# Machine-readable report / SARIF 2.1.0 for GitHub code scanning
secret-scrub --json app.log
secret-scrub --sarif app.log

# Only these rules, or everything except these
secret-scrub --only github-token,anthropic-key app.log
secret-scrub --disable generic-entropy app.log
```

Same CLI in both languages: `npx secret-scrub …` or `secret-scrub …` (Python entry point),
`python -m secret_scrub …` also works. Run `secret-scrub --help` for all options.

## Placeholder modes

| Mode | Output for a GitHub token | Use when |
|---|---|---|
| `label` *(default)* | `[REDACTED:github-token:620e24b6]` | you want the rule name + fingerprint |
| `hash` | `[REDACTED:620e24b6]` | you only need correlation, not the type |
| `mask` | `ghp_…78` | you want to eyeball which key it was |
| `plain` | `[REDACTED]` | smallest possible output |
| template | `***{type}***` or a function | you have your own placeholder convention |

The 8-hex fingerprint is the first 8 characters of `sha256(secret)` — identical in Node and
Python, deterministic across runs. Placeholders are **protected**: running `redact()` twice
never double-redacts, and already-redacted text is left alone.

## API at a glance

| | Node.js | Python |
|---|---|---|
| Redact text | `redact(text, opts)` → `{text, findings}` | `redact(text, **opts)` → `RedactionResult` |
| Redact to string | `redactText(text, opts)` | `redact_text(text, **opts)` |
| Reusable config | `createScrubber(opts)` | `Scrubber(...)` / `create_scrubber(**opts)` |
| Objects | `redactObject(value, opts)` | `redact_object(value, **opts)` |
| JSON text | `redactJson(text, opts)` | `redact_json(text, **opts)` |
| Errors | `redactError(err, opts)` | `redact_error(err)` / `redact_exception(err)` |
| Streaming | `createStreamScrubber(opts)` | `create_stream_scrubber(**opts)` |
| Rules | `listRules()` | `list_rules()` |

Common options: `mode`, `disable`, `only`, `allowlist`, `entropy`, `entropyThreshold` /
`entropy_threshold`, `placeholder`, `rules` (custom rule definitions). Full reference with
integration recipes: [docs/USAGE.md](docs/USAGE.md).

### Streaming

Feed chunks, get redacted text back as soon as it is safe to emit. A secret split across any
number of chunks is still caught — incomplete lines are held until their newline arrives, and
PEM blocks are held until their `END` line.

```js
import { createStreamScrubber } from 'secret-scrub';

const scrubber = createStreamScrubber();          // or .stream() for a Node Transform
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => process.stdout.write(scrubber.feed(chunk)));
process.stdin.on('end', () => process.stdout.write(scrubber.end()));
```

```python
from secret_scrub import create_stream_scrubber

scrubber = create_stream_scrubber()
out = scrubber.feed(chunk) + scrubber.end()
```

### Custom rules

```js
const { text } = redact('id acme_AbCdEfGh12345678', {
  rules: [{ id: 'acme-token', regex: 'acme_[A-Za-z0-9]{16}', flags: 'g', description: 'Acme token' }],
});
// 'id [REDACTED:acme-token:8f1c0d3e]'
```

Or from a file: `secret-scrub --rules my-rules.json app.log` where the file is a JSON array or
`{ "rules": [ … ] }`.

## Design principles

1. **Zero dependencies.** Nothing to audit, nothing to break, nothing to supply-chain.
2. **One rule set, two runtimes.** `rules/patterns.json` is compiled by both Node and Python, and
   a 42-case golden fixture runs in both test suites — if the outputs ever drift, CI fails.
3. **Specific over generic.** Rule order is priority: a known token format always beats the
   generic key/value and entropy rules. Overlapping matches are resolved deterministically.
4. **Safe by default, honest by design.** Redaction is best-effort pattern matching — it is a
   strong safety net, not a proof. Unknown formats need a custom rule; `mask` mode reveals a
   prefix/suffix; entropy detection only fires next to a secret-like keyword. See
   [Limitations](#limitations).
5. **No network, no telemetry, no magic.** Everything is local, synchronous, and readable.

## Limitations

- Pattern matching cannot catch a secret format it has never seen — add a custom rule or rely on
  the entropy detector for random-looking values near keywords like `token`/`key`/`secret`.
- Entropy detection is deliberately conservative (≥ 20 chars, mixed classes, keyword context) to
  avoid redacting UUIDs, git hashes and slugs.
- `mask` mode intentionally keeps the first 4 and last 2 characters for values ≥ 16 chars — use
  `label`/`hash`/`plain` when nothing may leak.
- Very long lines (> 1 MB without a newline) are flushed at token boundaries; a pathological
  token larger than the held-back tail could in theory straddle the cut.
- A custom placeholder template is not protected against re-redaction (the built-in modes are).

## Testing

```bash
npm test                                          # 109 Node tests (node:test)
python -m unittest discover -s python/tests       # 60 Python tests (unittest)
node scripts/bench.mjs                            # benchmark: ~2 MB synthetic log
```

The **golden fixture** (`fixtures/golden.template.json`, expanded at test time) is run by
both suites, so Node and Python are guaranteed to produce byte-identical output.

Measured on a laptop with Node 22: **2 MB of log lines redacted in ~79 ms (~25 MB/s)** — the
benchmark is `scripts/bench.mjs`.

## Roadmap

- [ ] More token formats (community-driven — open a "New rule" issue)
- [ ] `--fix` mode for `.env` files and config files
- [x] Optional allowlist file (`--allowlist-file allow.txt`), for exact known false positives
- [ ] Homebrew / standalone binaries
- [ ] Rule sets as versioned data packs

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for the dev
setup, how to add a rule, and the checks that must pass. Good first issues are labelled
[`good first issue`](https://github.com/nemesiseditzx/secret-scrub/labels/good%20first%20issue).

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 **Badhon EditzX**

---

<sub>Made with care by **Badhon EditzX** · [github.com/nemesiseditzx](https://github.com/nemesiseditzx) · if this saved you from a leak, a ⭐ helps.</sub>
