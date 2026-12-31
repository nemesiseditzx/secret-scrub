# secret-scrub usage guide

Complete reference for the Node.js and Python APIs, the CLI, custom rules and integrations.
By **Badhon EditzX** · [back to README](../README.md).

- [Options](#options)
- [Node.js API](#nodejs-api)
- [Python API](#python-api)
- [Streaming](#streaming)
- [Objects, JSON and errors](#objects-json-and-errors)
- [Custom rules](#custom-rules)
- [CLI reference](#cli-reference)
- [Integrations](#integrations)
- [CI: SARIF and GitHub code scanning](#ci-sarif-and-github-code-scanning)
- [FAQ](#faq)

## Options

| Node.js | Python | Default | Meaning |
|---|---|---|---|
| `mode` | `mode` | `'label'` | `label` \| `hash` \| `mask` \| `plain` |
| `rules` | `rules` | `[]` | extra custom rule definitions (appended after built-ins) |
| `disable` | `disable` | `[]` | rule ids to switch off (string or array) |
| `only` | `only` | — | run **only** these rule ids (string or array) |
| `allowlist` | `allowlist` | `[]` | exact strings or `RegExp`/`re.Pattern` that must never be redacted |
| `entropy` | `entropy` | `true` | set `false` to disable `generic-entropy` |
| `entropyThreshold` | `entropy_threshold` | `3.5` | Shannon entropy threshold in bits/char |
| `placeholder` | `placeholder` | — | template string with `{type}` / `{hash}`, or a function |
| `includeValues` | `include_values` | `false` | attach the raw secret to findings (use with care) |

Rule priority is **rule order**: built-in rules run in the order shown in
[docs/PATTERNS.md](PATTERNS.md) (specific formats first), then custom rules, then `generic-entropy`
last. When two matches overlap, the higher-priority rule wins.

## Node.js API

```js
import {
  redact, redactText, redactObject, redactJson, redactError,
  createScrubber, createStreamScrubber, listRules, hashValue, lineColumn,
  Scrubber, StreamScrubber, VERSION, AUTHOR,
} from 'secret-scrub';

// One-shot text redaction → { text, findings }
const { text, findings } = redact(input, { mode: 'label' });

// Reusable, pre-compiled scrubber (best for hot paths)
const scrubber = createScrubber({ mode: 'hash', disable: ['generic-entropy'] });
scrubber.redactText(input);

// Rules metadata
listRules(); // [{ id, category, description, type }, ...]
```

**Finding shape**

```ts
{
  type: 'github-token',       // rule id
  ruleId: 'github-token',
  start: 15, end: 55,         // offsets in the original string
  line: 2, column: 10,        // 1-based position
  hash: '620e24b6',           // sha256(secret).hex.slice(0, 8)
  placeholder: '[REDACTED:github-token:620e24b6]',
  value?: '…'                 // only with includeValues: true
}
```

**Placeholder as a function**

```js
redact(input, { placeholder: ({ type, hash }) => `«${type}·${hash}»` });
```

**Options errors** throw `RangeError` for an unknown `mode` / empty `only` / bad
`entropyThreshold`, and `TypeError` for non-string input or non-object options.

## Python API

```python
from secret_scrub import (
    redact, redact_text, redact_object, redact_json, redact_error, redact_exception,
    Scrubber, create_scrubber, create_stream_scrubber, list_rules,
    hash_value, line_column, PLACEHOLDER_RE, VERSION, AUTHOR, __version__, __author__,
)

result = redact(text, mode="label")          # RedactionResult(text, findings)
result.text
result.findings[0].type, result.findings[0].line, result.findings[0].hash

scrubber = Scrubber(mode="hash", disable=["generic-entropy"])   # or create_scrubber(...)
scrubber.redact_text(text)
```

**Finding shape** — a `Finding` dataclass: `type`, `rule_id`, `start`, `end`, `line`, `column`,
`hash`, `placeholder`, `value` (only with `include_values=True`).

**Placeholder as a callable**

```python
redact(text, placeholder=lambda f: f"«{f['type']}·{f['hash']}»")
```

Options names use snake_case where the Node names are camelCase: `entropy_threshold`,
`include_values`. Everything else is identical.

## Streaming

Secrets are detected on complete lines only; an incomplete trailing line is buffered so that a
token cut in the middle by a chunk boundary is still redacted. PEM private-key blocks are held
until their `END` line arrives.

```js
import { createStreamScrubber } from 'secret-scrub';

const s = createStreamScrubber({ maxLineBuffer: 1024 * 1024 });
let out = '';
out += s.feed(chunk1);   // redacted text safe to emit now (may be '')
out += s.end(chunk2);    // last chunk + flush
```

```js
// As a Node Transform for pipelines
readable.pipe(createStreamScrubber().stream()).pipe(writable);
```

```python
from secret_scrub import create_stream_scrubber

s = create_stream_scrubber(max_line_buffer=1024 * 1024)
out = s.feed(chunk) + s.end()
```

Guarantee: feeding a text in **any** chunk split produces the same output as `redact(text)`,
for text that ends with a newline (or after `end()` is called). The test suite checks every
two-cut split and every single-character feed.

Pathological single lines larger than `maxLineBuffer` are flushed at the nearest token
boundary (space, tab, newline, `,`, `;`, `&`, `"`, `|`) within 512 chars before the cut.

## Objects, JSON and errors

```js
redactObject({ user: 'badhon', password: 'x', nested: { apiKey: 'y', note: `leak ${token}` } });
// sensitive keys (password, token, apiKey, client_secret, authorization, cookie, …) → placeholder

redactJson('{"password":"x","note":"leak ghp_…"}');   // JSON parse → walk → compact JSON
redactError(err);                                      // { name, message, stack, code?, cause? }
```

```python
redact_object({"password": "x", "nested": {"apiKey": "y"}})
redact_json('{"password":"x"}')
redact_error(exc)        # dict: name, message, stack
redact_exception(exc)    # redacted traceback string
```

- Sensitive-key detection uses `SENSITIVE_KEY_RE` (pass/password/passwd, secret, token, api_key,
  apikey, auth/authorization, cookie, credential, private_key, session/session_id, access_key,
  refresh_token, client_secret, signature, passphrase).
- Values under sensitive keys are redacted as rule `sensitive-key`; object/array values under a
  sensitive key are replaced by a single placeholder.
- Strings elsewhere in the object go through the normal text rules.
- Circular references become `[Circular]`, `Date` values are cloned, `Error`/exception values are
  converted with `redactError`/`redact_error`, `Map`/`Set` are walked.
- Already-redacted strings and objects are left alone (idempotent).

## Custom rules

A rule definition is a plain object:

```json
{ "id": "acme-token", "category": "custom", "description": "Acme API token",
  "regex": "acme_[A-Za-z0-9]{16}", "flags": "g", "group": 0 }
```

- `id` — unique, appears in placeholders and reports.
- `regex` — a string (or `RegExp` / compiled pattern in code). Keep it valid in both JS and
  Python if you want portable rules; flags support `i` (and `g` is implied).
- `group` — which capture group to redact (default `0` = the whole match). Use `1` to keep a
  prefix like `Bearer ` outside the placeholder.
- `type: "entropy"` — only for the built-in entropy rule; custom rules are regex rules.

```js
redact(text, { rules: [{ id: 'acme-token', regex: 'acme_[A-Za-z0-9]{16}' }] });
```

```bash
secret-scrub --rules my-rules.json app.log     # file: [ … ] or { "rules": [ … ] }
```

Custom rules run after all built-ins (except `generic-entropy`, which is always last).

## CLI reference

```
secret-scrub [options] [file ...]          Redact stdin or files to stdout
secret-scrub --check [options] [file ...]  Report findings only (exit 1 when secrets are found)
secret-scrub --json  [options] [file ...]  Print a JSON report (exit 1 when secrets are found)
secret-scrub --sarif [options] [file ...]  Print a SARIF 2.1.0 report (exit 1 when secrets are found)
```

| Option | Meaning |
|---|---|
| `-m, --mode <label\|hash\|mask\|plain>` | placeholder style (default `label`) |
| `-c, --check` | no redacted output; summary to stderr; exit 1 on findings |
| `-j, --json` | JSON report to stdout |
| `--sarif` | SARIF 2.1.0 report to stdout |
| `--only <ids>` | comma-separated rule ids to run |
| `--disable <ids>` | comma-separated rule ids to skip |
| `--no-entropy` | disable `generic-entropy` |
| `--entropy-threshold <n>` | entropy threshold (default 3.5) |
| `--rules <file>` | load extra rules from JSON |
| `--allowlist-file <file>` | load exact allowed values from a UTF-8 text file (repeatable) |
| `--list-rules` | print built-in rules and exit |
| `--version` | print version + author and exit |
| `-h, --help` | help |

Exit codes: `0` clean / success · `1` findings in `--check`/`--json`/`--sarif` mode ·
`2` usage or I/O error. `-` as an input file name reads stdin. Multiple input files are processed in order.

**Allowlist files**

Both CLIs accept `--allowlist-file allow.txt` (or `--allowlist-file=allow.txt`) to retain
known non-secret values that would otherwise be false positives. List one exact, case-sensitive
value per line in a UTF-8 text file (optional BOM; LF, CRLF or CR line endings). Leading and
trailing spaces and tabs are trimmed; blank lines and full-line comments beginning with `#` are
ignored. Entries are literal strings, not regexes, and repeated flags combine their entries.

```sh
secret-scrub --allowlist-file known-false-positives.txt --check app.log
```

The allowlist applies to redaction, check, JSON and SARIF alike. A missing, unreadable or invalid
UTF-8 allowlist file exits 2 before emitting input or reports. Only allowlist values known to be
safe to expose; allowlisted values are deliberately left as-is in redacted text. Do not add
real credentials to these files, and do not accept an untrusted allowlist.

**JSON report**

```json
{
  "tool": "secret-scrub",
  "version": "1.0.0",
  "author": "Badhon EditzX",
  "total": 1,
  "files": [
    { "path": "app.log", "findings": [{ "rule": "github-token", "line": 12, "column": 7, "hash": "620e24b6" }] }
  ]
}
```

## Integrations

### Node.js: redact console and logger output

```js
import { createScrubber } from 'secret-scrub';
const scrubber = createScrubber();

// Wrap console methods
for (const level of ['log', 'info', 'warn', 'error', 'debug']) {
  const original = console[level].bind(console);
  console[level] = (...args) =>
    original(...args.map((a) => (typeof a === 'string' ? scrubber.redactText(a) : scrubber.redactObject(a))));
}
```

With **pino**, add a `formatters.log` hook that runs `scrubber.redactObject(obj)` on every log
object. With **winston**, use `format((info) => scrubber.redactObject(info))()` as the first
format. See `examples/express-middleware.mjs` for an Express error handler.

### Python: redact logging records

```python
import logging
from secret_scrub import create_scrubber

class ScrubFilter(logging.Filter):
    def __init__(self):
        super().__init__()
        self.scrubber = create_scrubber()

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        safe = self.scrubber.redact_text(msg)
        if safe != msg:
            record.msg, record.args = safe, None
        return True

# Attach to handlers (or both logger and handlers): logger-level filters are NOT
# applied to records propagated from child loggers, only handler-level filters are.
root = logging.getLogger()
root.addFilter(ScrubFilter())
for handler in root.handlers:
    handler.addFilter(ScrubFilter())
```

See `examples/logging-python.py` for a runnable version.

### Error trackers

```js
import * as Sentry from '@sentry/node';
import { redactError } from 'secret-scrub';
Sentry.init({ beforeSend(event) { return event; } });
process.on('uncaughtException', (err) => {
  logger.error(redactError(err));   // safe descriptor, never the raw stack
});
```

## CI: SARIF and GitHub code scanning

`secret-scrub --sarif logs/` writes a SARIF 2.1.0 report you can upload to GitHub:

```yaml
- name: Scan logs for secrets
  run: npx secret-scrub --sarif ./logs > secret-scrub.sarif || true
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: secret-scrub.sarif
```

Exit code `1` means secrets were found; `2` means the tool could not run (bad flag, unreadable
file). `--check` is the simplest CI gate: fail the build when any secret is present.

## FAQ

**Does it send anything anywhere?** No. No network calls, no telemetry, no dependencies.

**Is it safe to run on production data?** It is in-memory string processing; there is no state
and no I/O besides the files you pass in.

**Why is the hash only 8 hex chars?** Enough to correlate occurrences of the same secret without
being useful to an attacker, and short enough to keep log lines readable.

**How do Node and Python stay in sync?** One `rules/patterns.json`, one
`fixtures/golden.template.json` that both test suites expand and execute (42 cases,
byte-identical output required).

**How do I add a rule?** See [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-rule).

---

<sub>secret-scrub — by **Badhon EditzX**</sub>
