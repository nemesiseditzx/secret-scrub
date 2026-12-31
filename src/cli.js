import { readFileSync, statSync } from 'node:fs';
import { Scrubber, VERSION, AUTHOR, MODES } from './scrubber.js';
import { listRules } from './rules.js';

const REPO_URL = 'https://github.com/nemesiseditzx/secret-scrub';

export const HELP = `secret-scrub ${VERSION} \u2014 redact secrets from logs, errors and telemetry
by ${AUTHOR} \u00b7 MIT License \u00b7 ${REPO_URL}

Usage:
  secret-scrub [options] [file ...]          Redact stdin or files to stdout
  secret-scrub --check [options] [file ...]  Report findings only (exit 1 when secrets are found)
  secret-scrub --json  [options] [file ...]  Print a JSON report (exit 1 when secrets are found)
  secret-scrub --sarif [options] [file ...]  Print a SARIF 2.1.0 report (exit 1 when secrets are found)

Options:
  -m, --mode <label|hash|mask|plain>  Placeholder style (default: label)
  -c, --check                         Do not print redacted text; report findings to stderr
  -j, --json                          Print a machine-readable JSON report to stdout
      --sarif                         Print a SARIF 2.1.0 report to stdout
      --only <ids>                    Only run the comma-separated rule ids
      --disable <ids>                 Disable the comma-separated rule ids
      --no-entropy                    Disable generic entropy detection
      --entropy-threshold <n>         Entropy threshold in bits/char (default: 3.5)
      --rules <file>                  Load extra rules from a JSON file
      --allowlist-file <file>         Load exact allowed values, one per line (repeatable)
      --list-rules                    List built-in rules and exit
      --version                       Print version and author and exit
  -h, --help                          Show this help

Exit codes: 0 no findings, 1 findings (--check/--json/--sarif), 2 usage or I/O error.
`;

export class UsageError extends Error {}

function splitIds(value) {
  return value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function readStream(stream) {
  if (typeof stream === 'string') return stream;
  const chunks = [];
  for await (const chunk of stream) chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
  return Buffer.concat(chunks).toString('utf8');
}

function parseArgs(argv) {
  const o = {
    mode: 'label', check: false, json: false, sarif: false, only: [], disable: [],
    entropy: true, entropyThreshold: undefined, ruleFiles: [], allowlistFiles: [], files: [],
    help: false, version: false, listRules: false,
  };
  const args = [...argv];
  for (let i = 0; i < args.length; i++) {
    let a = args[i];
    if (a === '--') {
      o.files.push(...args.slice(i + 1));
      break;
    }
    if (a === '-' || !a.startsWith('-')) {
      o.files.push(a);
      continue;
    }
    let inline = null;
    if (a.startsWith('--') && a.includes('=')) {
      const eq = a.indexOf('=');
      inline = a.slice(eq + 1);
      a = a.slice(0, eq);
    }
    const value = (flag) => {
      if (inline !== null) return inline;
      i += 1;
      if (i >= args.length) throw new UsageError(`missing value for ${flag}`);
      return args[i];
    };
    switch (a) {
      case '-h': case '--help': o.help = true; break;
      case '--version': o.version = true; break;
      case '--list-rules': o.listRules = true; break;
      case '-c': case '--check': o.check = true; break;
      case '-j': case '--json': o.json = true; break;
      case '--sarif': o.sarif = true; break;
      case '--no-entropy': o.entropy = false; break;
      case '-m': case '--mode': o.mode = value(a); break;
      case '--only': o.only.push(...splitIds(value(a))); break;
      case '--disable': o.disable.push(...splitIds(value(a))); break;
      case '--entropy-threshold': {
        const raw = value(a);
        const n = Number(raw);
        if (!Number.isFinite(n)) throw new UsageError(`invalid number for --entropy-threshold: ${raw}`);
        o.entropyThreshold = n;
        break;
      }
      case '--rules': o.ruleFiles.push(value(a)); break;
      case '--allowlist-file': {
        const file = value(a);
        if (!file || (inline === null && file.startsWith('-'))) throw new UsageError(`missing value for ${a}`);
        o.allowlistFiles.push(file);
        break;
      }
      default: throw new UsageError(`unknown option: ${a}`);
    }
  }
  return o;
}

function loadCustomRules(files) {
  const rules = [];
  for (const file of files) {
    let doc;
    try {
      doc = JSON.parse(readFileSync(file, 'utf8'));
    } catch (err) {
      throw new UsageError(`cannot load rules from ${file}: ${err.message}`);
    }
    const list = Array.isArray(doc) ? doc : doc && Array.isArray(doc.rules) ? doc.rules : null;
    if (!list) throw new UsageError(`rules file ${file} must be a JSON array or an object with a "rules" array`);
    rules.push(...list);
  }
  return rules;
}

function loadAllowlist(files) {
  const values = new Set();
  for (const file of files) {
    let text;
    try {
      if (!statSync(file).isFile()) throw new UsageError(`allowlist file ${file} is not a regular file`);
      text = new TextDecoder('utf-8', { fatal: true }).decode(readFileSync(file));
    } catch (err) {
      if (err instanceof UsageError) throw err;
      // Report the filename, never the content of a malformed allowlist.
      const detail = err.code === 'ERR_ENCODING_INVALID_ENCODED_DATA' ? 'invalid UTF-8' : err.code || 'I/O error';
      throw new UsageError(`cannot load allowlist from ${file}: ${detail}`);
    }
    for (const line of text.split(/\r\n|\r|\n/)) {
      // Match Python's space/tab trimming in linear time, even for long lines.
      let start = 0;
      let end = line.length;
      while (start < end && (line[start] === ' ' || line[start] === '\t')) start++;
      while (end > start && (line[end - 1] === ' ' || line[end - 1] === '\t')) end--;
      const value = line.slice(start, end);
      if (value && !value.startsWith('#')) values.add(value);
    }
  }
  return [...values];
}

function buildSarif(results, scrubber) {
  const sarifRules = scrubber.rules.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.description || r.id },
  }));
  const resultsArr = [];
  for (const file of results) {
    for (const f of file.findings) {
      resultsArr.push({
        ruleId: f.rule,
        level: 'error',
        message: { text: `Possible ${f.rule} exposed (hash ${f.hash})` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: file.path },
            region: { startLine: f.line, startColumn: f.column },
          },
        }],
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'secret-scrub',
          version: VERSION,
          informationUri: REPO_URL,
          rules: sarifRules,
        },
      },
      results: resultsArr,
    }],
  };
}

export async function runCli(argv, io = {}) {
  const stdin = io.stdin ?? process.stdin;
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  let opts;
  try {
    opts = parseArgs(argv);
    if (opts.help) {
      stdout.write(HELP);
      return 0;
    }
    if (opts.version) {
      stdout.write(`secret-scrub ${VERSION} \u2014 by ${AUTHOR} (MIT License)\n`);
      return 0;
    }
    if (opts.listRules) {
      const rows = listRules();
      const width = Math.max(...rows.map((r) => r.id.length)) + 2;
      let out = `secret-scrub built-in rules (v${VERSION})\n`;
      for (const r of rows) out += `  ${r.id.padEnd(width)}${r.category.padEnd(10)}${r.description}\n`;
      stdout.write(out);
      return 0;
    }
    if ([opts.check, opts.json, opts.sarif].filter(Boolean).length > 1) {
      throw new UsageError('choose only one of --check, --json or --sarif');
    }
    const customRules = loadCustomRules(opts.ruleFiles);
    const allowlist = loadAllowlist(opts.allowlistFiles);
    let scrubber;
    try {
      scrubber = new Scrubber({
        mode: opts.mode,
        only: opts.only.length ? opts.only : undefined,
        disable: opts.disable,
        entropy: opts.entropy,
        entropyThreshold: opts.entropyThreshold,
        rules: customRules,
        allowlist,
      });
    } catch (err) {
      throw new UsageError(err.message);
    }

    const inputs = [];
    const usesStdin = opts.files.length === 0 || opts.files.includes('-');
    let stdinText = null;
    if (usesStdin) stdinText = await readStream(stdin);
    if (opts.files.length === 0) {
      inputs.push({ path: '<stdin>', text: stdinText });
    } else {
      let consumedStdin = false;
      for (const file of opts.files) {
        if (file === '-') {
          inputs.push({ path: '<stdin>', text: consumedStdin ? '' : stdinText });
          consumedStdin = true;
          continue;
        }
        try {
          inputs.push({ path: file, text: readFileSync(file, 'utf8') });
        } catch (err) {
          stderr.write(`secret-scrub: cannot read ${file}: ${err.message}\n`);
          return 2;
        }
      }
    }

    if (!opts.check && !opts.json && !opts.sarif) {
      for (const input of inputs) stdout.write(scrubber.redact(input.text).text);
      return 0;
    }

    const results = inputs.map((input) => ({
      path: input.path,
      findings: scrubber.redact(input.text).findings.map((f) => ({
        rule: f.ruleId, line: f.line, column: f.column, hash: f.hash,
      })),
    }));
    const total = results.reduce((n, r) => n + r.findings.length, 0);

    if (opts.json) {
      stdout.write(`${JSON.stringify({ tool: 'secret-scrub', version: VERSION, author: AUTHOR, total, files: results }, null, 2)}\n`);
    } else if (opts.sarif) {
      stdout.write(`${JSON.stringify(buildSarif(results, scrubber), null, 2)}\n`);
    } else {
      let out = total > 0 ? `secret-scrub: ${total} secret(s) found\n` : 'secret-scrub: no secrets found\n';
      for (const r of results) {
        for (const f of r.findings) out += `  ${r.path}:${f.line}:${f.column}  ${f.rule}  [${f.hash}]\n`;
      }
      stderr.write(out);
    }
    return total > 0 ? 1 : 0;
  } catch (err) {
    if (err instanceof UsageError) {
      stderr.write(`secret-scrub: ${err.message}\nRun "secret-scrub --help" for usage.\n`);
      return 2;
    }
    stderr.write(`secret-scrub: unexpected error: ${err && err.stack ? err.stack : err}\n`);
    return 2;
  }
}

export { MODES };
