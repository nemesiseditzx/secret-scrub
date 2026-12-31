"""Command line interface for secret-scrub — by Badhon EditzX."""

from __future__ import annotations

import json
import os
import stat
import sys
from typing import Any, Dict, List, Optional, TextIO

from .rules import list_rules
from .scrubber import AUTHOR, VERSION, Scrubber

REPO_URL = "https://github.com/nemesiseditzx/secret-scrub"

HELP = f"""secret-scrub {VERSION} \u2014 redact secrets from logs, errors and telemetry
by {AUTHOR} \u00b7 MIT License \u00b7 {REPO_URL}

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
"""


class UsageError(Exception):
    """Bad command line usage."""


def _split_ids(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _parse_args(argv: List[str]) -> Dict[str, Any]:
    o: Dict[str, Any] = {
        "mode": "label", "check": False, "json": False, "sarif": False, "only": [], "disable": [],
        "entropy": True, "entropy_threshold": None, "rule_files": [], "allowlist_files": [], "files": [],
        "help": False, "version": False, "list_rules": False,
    }
    args = list(argv)
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            o["files"].extend(args[i + 1:])
            break
        if a == "-" or not a.startswith("-"):
            o["files"].append(a)
            i += 1
            continue
        inline: Optional[str] = None
        if a.startswith("--") and "=" in a:
            a, inline = a.split("=", 1)

        def value(flag: str) -> str:
            nonlocal i
            if inline is not None:
                return inline
            i += 1
            if i >= len(args):
                raise UsageError(f"missing value for {flag}")
            return args[i]

        if a in ("-h", "--help"):
            o["help"] = True
        elif a == "--version":
            o["version"] = True
        elif a == "--list-rules":
            o["list_rules"] = True
        elif a in ("-c", "--check"):
            o["check"] = True
        elif a in ("-j", "--json"):
            o["json"] = True
        elif a == "--sarif":
            o["sarif"] = True
        elif a == "--no-entropy":
            o["entropy"] = False
        elif a in ("-m", "--mode"):
            o["mode"] = value(a)
        elif a == "--only":
            o["only"].extend(_split_ids(value(a)))
        elif a == "--disable":
            o["disable"].extend(_split_ids(value(a)))
        elif a == "--entropy-threshold":
            raw = value(a)
            try:
                o["entropy_threshold"] = float(raw)
            except ValueError:
                raise UsageError(f"invalid number for --entropy-threshold: {raw}")
        elif a == "--rules":
            o["rule_files"].append(value(a))
        elif a == "--allowlist-file":
            path = value(a)
            if not path or (inline is None and path.startswith("-")):
                raise UsageError(f"missing value for {a}")
            o["allowlist_files"].append(path)
        else:
            raise UsageError(f"unknown option: {a}")
        i += 1
    return o


def _load_custom_rules(files: List[str]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for path in files:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except Exception as exc:
            raise UsageError(f"cannot load rules from {path}: {exc}")
        if isinstance(doc, list):
            rules.extend(doc)
        elif isinstance(doc, dict) and isinstance(doc.get("rules"), list):
            rules.extend(doc["rules"])
        else:
            raise UsageError(
                f'rules file {path} must be a JSON array or an object with a "rules" array'
            )
    return rules


def _load_allowlist(files: List[str]) -> List[str]:
    values: Dict[str, None] = {}
    for path in files:
        try:
            if not stat.S_ISREG(os.stat(path).st_mode):
                raise UsageError(f"allowlist file {path} is not a regular file")
            with open(path, "r", encoding="utf-8-sig") as fh:
                for line in fh:
                    value = line.rstrip("\n").strip(" \t")
                    if value and not value.startswith("#"):
                        values[value] = None
        except UnicodeError:
            # Do not include the offending bytes or any allowed values in errors.
            raise UsageError(f"cannot load allowlist from {path}: invalid UTF-8")
        except (OSError, ValueError) as exc:
            detail = exc.strerror if isinstance(exc, OSError) else "invalid path"
            raise UsageError(f"cannot load allowlist from {path}: {detail}")
    return list(values)


def _build_sarif(results: List[Dict[str, Any]], scrubber: Scrubber) -> Dict[str, Any]:
    sarif_rules = [
        {"id": r.id, "name": r.id, "shortDescription": {"text": r.description or r.id}}
        for r in scrubber.rules
    ]
    sarif_results = []
    for file in results:
        for f in file["findings"]:
            sarif_results.append(
                {
                    "ruleId": f["rule"],
                    "level": "error",
                    "message": {"text": f"Possible {f['rule']} exposed (hash {f['hash']})"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": file["path"]},
                                "region": {"startLine": f["line"], "startColumn": f["column"]},
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secret-scrub",
                        "version": VERSION,
                        "informationUri": REPO_URL,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def main(
    argv: Optional[List[str]] = None,
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
) -> int:
    """Entry point. Returns the process exit code."""
    argv = list(sys.argv[1:] if argv is None else argv)
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        opts = _parse_args(argv)
        if opts["help"]:
            stdout.write(HELP)
            return 0
        if opts["version"]:
            stdout.write(f"secret-scrub {VERSION} \u2014 by {AUTHOR} (MIT License)\n")
            return 0
        if opts["list_rules"]:
            rows = list_rules()
            width = max(len(r["id"]) for r in rows) + 2
            out = f"secret-scrub built-in rules (v{VERSION})\n"
            for r in rows:
                out += f"  {r['id']:<{width}}{r['category']:<10}{r['description']}\n"
            stdout.write(out)
            return 0
        if sum(1 for k in ("check", "json", "sarif") if opts[k]) > 1:
            raise UsageError("choose only one of --check, --json or --sarif")
        custom_rules = _load_custom_rules(opts["rule_files"])
        allowlist = _load_allowlist(opts["allowlist_files"])
        try:
            scrubber = Scrubber(
                mode=opts["mode"],
                only=opts["only"] or None,
                disable=opts["disable"],
                entropy=opts["entropy"],
                entropy_threshold=(
                    3.5 if opts["entropy_threshold"] is None else opts["entropy_threshold"]
                ),
                rules=custom_rules,
                allowlist=allowlist,
            )
        except (ValueError, TypeError) as exc:
            raise UsageError(str(exc))

        inputs: List[Dict[str, str]] = []
        uses_stdin = (not opts["files"]) or ("-" in opts["files"])
        stdin_text = stdin.read() if uses_stdin else None
        if not opts["files"]:
            inputs.append({"path": "<stdin>", "text": stdin_text or ""})
        else:
            consumed = False
            for path in opts["files"]:
                if path == "-":
                    inputs.append({"path": "<stdin>", "text": "" if consumed else (stdin_text or "")})
                    consumed = True
                    continue
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        inputs.append({"path": path, "text": fh.read()})
                except OSError as exc:
                    stderr.write(f"secret-scrub: cannot read {path}: {exc}\n")
                    return 2

        if not opts["check"] and not opts["json"] and not opts["sarif"]:
            for item in inputs:
                stdout.write(scrubber.redact(item["text"]).text)
            return 0

        results = []
        for item in inputs:
            findings = scrubber.redact(item["text"]).findings
            results.append(
                {
                    "path": item["path"],
                    "findings": [
                        {"rule": f.rule_id, "line": f.line, "column": f.column, "hash": f.hash}
                        for f in findings
                    ],
                }
            )
        total = sum(len(r["findings"]) for r in results)

        if opts["json"]:
            report = {
                "tool": "secret-scrub",
                "version": VERSION,
                "author": AUTHOR,
                "total": total,
                "files": results,
            }
            stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        elif opts["sarif"]:
            stdout.write(json.dumps(_build_sarif(results, scrubber), indent=2, ensure_ascii=False) + "\n")
        else:
            out = (
                f"secret-scrub: {total} secret(s) found\n"
                if total > 0
                else "secret-scrub: no secrets found\n"
            )
            for r in results:
                for f in r["findings"]:
                    out += f"  {r['path']}:{f['line']}:{f['column']}  {f['rule']}  [{f['hash']}]\n"
            stderr.write(out)
        return 1 if total > 0 else 0
    except UsageError as exc:
        stderr.write(f'secret-scrub: {exc}\nRun "secret-scrub --help" for usage.\n')
        return 2


if __name__ == "__main__":
    sys.exit(main())
