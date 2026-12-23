# MCP Security Lite

**A tiny, offline, read-only checker for MCP client configuration files.**
Four high-frequency heuristic checks, zero dependencies, zero network calls, secrets always redacted.

By Yimu ([X_HANDLE: @YimuNaiWa]) · Free & open source (MIT) · Python 3.10+

> **Defensive use only.** Run this tool only on configuration files you own or are explicitly authorized to review. It reads the file you point it at and never modifies it, executes servers, or contacts the network.

## Why

Your MCP client config quietly decides what an AI agent can read, run, and reach. A token pasted into `env`, a dev server bound to `0.0.0.0`, a filesystem server pointed at `/`, or an `npx ...@latest` that changes underneath you are easy to miss in review. MCP Security Lite catches these four common patterns in a second, locally.

## Quickstart

No installation and no packages: clone or download this repository, then run the script.

```bash
# 1. See what the checker flags in the intentionally insecure sample (all secrets are FAKE)
python3 check_mcp_lite.py examples/insecure_mcp.example.json

# 2. Compare with the hardened sample (0 findings, exit code 0)
python3 check_mcp_lite.py examples/hardened_mcp.example.json

# 3. Check your own config (read-only)
python3 check_mcp_lite.py path/to/mcp.json

# 4. Machine-readable report
python3 check_mcp_lite.py path/to/mcp.json --json

# 5. Treat MEDIUM findings as failures too (default threshold is high)
python3 check_mcp_lite.py path/to/mcp.json --fail-on medium

# 6. Run the test suite
python3 -m unittest -v test_lite.py
```

### Options

| Option | Meaning |
|---|---|
| `--json` | Print a JSON report (same redaction as text output) |
| `--fail-on {none,medium,high}` | Exit `1` if any finding is at or above this severity. **Default: `high`** |
| `--list-rules` | Print the 4 Lite rules |
| `--version` | Print the version |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan finished; no finding at or above `--fail-on` |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Input or usage error: missing file, malformed JSON, duplicate JSON key, unrecognized structure, or an incomplete scan (a server entry that is not an object) |

### Supported config shapes

- `{ "mcpServers": { ... } }`: the common format used by Claude Desktop, Cursor (`.cursor/mcp.json`), Windsurf and others
- `{ "servers": { ... } }`: VS Code-style
- `{ "name": { "command": ... }, ... }`: a bare map of server entries

Strict JSON only. Duplicate keys are rejected (exit `2`) instead of silently keeping the last value, so an earlier value cannot escape the scan.

## The 4 Lite checks

| Rule | Severity | What it flags |
|---|---|---|
| `LITE001` | HIGH | Hardcoded secrets or plaintext tokens in `env`, `headers`, `args`, or URLs with inline credentials. `${ENV_VAR}`, `$VAR`, `${env:VAR}` and similar references are treated as placeholders. Values are always shown as `[REDACTED]`. |
| `LITE002` | HIGH | Binding to all interfaces (`0.0.0.0` / `::`), or a plain `http://` remote endpoint. Loopback `http://` URLs (`localhost`, `127.0.0.1`, `[::1]`) are allowed. |
| `LITE003` | HIGH | Overbroad filesystem scope (`/`, `~`, `$HOME`, `C:\`, system roots, or `../` traversal), or launching through a shell/interpreter wrapper (`sh -c`, `bash -c`, `cmd /c`, `powershell -Command`, `python -c`). |
| `LITE004` | MEDIUM | Unpinned execution: `npx`/`uvx` packages without an exact version or with `@latest`, and Docker images with `:latest` or no tag/digest. |

## Free Lite vs. Full Kit v1.0

| | **Free Lite (this repo)** | **Full Kit v1.0** |
|---|---|---|
| Config auditor | 4 heuristic checks (LITE001–LITE004), text or JSON output | Offline read-only auditor with 13 rules (MCP001–MCP013), text, JSON, or Markdown reports, minimum-severity filtering, approved project roots |
| Extra coverage in Full Kit | — | Disabled TLS verification, blanket approval flags / `autoApprove: ["*"]`, risky `PATH` / `LD_PRELOAD` / `NODE_OPTIONS` overrides, remote endpoints whose authentication is not established by the config (informational), secrets reused across servers, scripts in temp/Downloads folders, JSONC (`//` comments, trailing commas), more config shapes |
| Checklist | 12-item Markdown checklist ([CHECKLIST-LITE.md](CHECKLIST-LITE.md)) | 25-point printable checklist |
| Guide | — | 16-page PDF playbook (server hardening, agent & tool permission boundaries, trust boundaries, first-minutes response runbook) |
| Samples | Insecure + hardened sample configs | Insecure + hardened sample configs + sample audit report |
| Templates & automation | — | GitHub Actions CI workflow, 5-minute incident drill worksheet, starter MCP policy (JSON + field guide) |
| Tests | `unittest` suite for the Lite checker | `unittest` suite for the full auditor |
| License | MIT | Paid license (Individual / Team tiers) |

Get the Full Kit v1.0: [FULL_KIT_URL]

## Checklist

Twelve quick self-checks, grouped by area: [CHECKLIST-LITE.md](CHECKLIST-LITE.md).

## Limitations

- **Static heuristics only.** The checker reads a configuration file as text/JSON. It does not run servers, inspect server code, or observe runtime behavior.
- **Not a guarantee.** A clean result means none of the 4 Lite patterns matched. False positives and false negatives are possible.
- **Manual review required.** Treat every finding as a prompt to review, and review clean configs too, especially tool permissions and approval settings, which Lite does not check.
- **Strict JSON.** Files with comments or trailing commas are reported as invalid JSON (exit `2`).

## Safety properties

- Standard library only; imports no networking or subprocess modules (enforced by a test).
- Read-only: the input file is opened for reading only.
- Redaction: detected secret values are replaced by `[REDACTED]` in every output format. No value, prefix, or hash is printed.

## Support

If this saved you a review cycle, you can support the work:

- GitHub Sponsors: [GITHUB_SPONSORS_URL]
- Ko-fi: [KO_FI_URL]
- Follow along on X: [X_HANDLE: @YimuNaiWa]

## License

[MIT](LICENSE). The MIT license covers only this Lite repository, not the paid Full Kit v1.0.
