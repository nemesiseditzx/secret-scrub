# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Both CLIs accept repeatable `--allowlist-file <file>` for exact, known-safe false positives.
  Invalid or unreadable allowlist files exit 2 before processing input.

## [1.0.0] - 2026-12-31

First public release — by Badhon EditzX.

### Added

- **46 built-in rules**: 45 regex rules covering AI provider keys (Anthropic, OpenAI, OpenRouter,
  Google, xAI, Groq, Hugging Face, Perplexity, Replicate), git and package tokens (GitHub, GitLab,
  npm, PyPI, Docker), cloud keys (AWS, DigitalOcean, Netlify, Databricks), payments (Stripe),
  chat and webhooks (Slack, Discord, Telegram), auth tokens (JWT, Authorization header, Bearer,
  x-api-key, Cookie, Basic auth URLs, Sentry DSN), email/telecom/SaaS tokens (SendGrid, Mailgun,
  Twilio, Linear, Notion, Supabase, Shopify, Atlassian, 1Password, Grafana), PEM private key
  blocks, a generic key/value rule (`password=`, `token:`, `api_key=`), and one entropy-based
  rule (`generic-entropy`) for unknown high-entropy secrets next to secret-like keywords.
- **Zero dependencies** in both runtimes: Node.js (ESM, Node 18+) and Python (3.9+, stdlib only).
- **Stable placeholders**: `[REDACTED:<rule>:<hash8>]` where the hash is the first 8 hex chars of
  SHA-256 of the secret, so the same secret always maps to the same token in Node and Python.
- **Four placeholder modes**: `label`, `hash`, `mask`, `plain`, plus a custom `{type}`/`{hash}`
  template or function.
- **Safe defaults**: idempotent redaction, placeholder protection (already-redacted text is never
  re-redacted), value skip-list for placeholders (`<...>`, `${...}`, `{{...}}`, `***`, ...).
- **JSON-aware API**: `redactObject()`, `redactJson()`, `redactError()` / `redact_exception()`.
- **Streaming API**: `createStreamScrubber()` / `create_stream_scrubber()` — line-buffered with
  PEM-aware holds; a secret split across any chunk boundary is still caught.
- **CLI** (`secret-scrub`): redact stdin/files, `--check` (exit 1 on findings), `--json` report,
  `--sarif` SARIF 2.1.0 report for GitHub code scanning, `--only`, `--disable`, `--no-entropy`,
  `--entropy-threshold`, `--rules <file>`, `--list-rules`.
- **Custom rules**: pass rule definitions in code or load them with `--rules rules.json`.
- **Shared rule set**: one `rules/patterns.json` compiled by both Node and Python; a golden
  fixture of 42 cases runs against both test suites to guarantee identical output.
- Documentation (`docs/USAGE.md`, `docs/PATTERNS.md`), examples, CI for Node 18/20/22 and
  Python 3.9/3.11/3.13, and release workflows for npm and PyPI.

[1.0.0]: https://github.com/nemesiseditzx/secret-scrub/releases/tag/v1.0.0
