#!/usr/bin/env python3
"""check_mcp_lite.py - offline, read-only lite checker for MCP client config files.

Free Lite edition for the AI Agent & MCP Security Hardening Kit by Yimu (@YimuNaiWa).

Four heuristic checks:
  LITE001 (HIGH)    Hardcoded secrets / plaintext tokens
  LITE002 (HIGH)    Exposed network binding (0.0.0.0 / ::) or plain http:// remote endpoint
  LITE003 (HIGH)    Overbroad filesystem scope or shell/interpreter wrapper
  LITE004 (MEDIUM)  Unpinned package (npx/uvx) or Docker image

Safety: Python standard library only, no network access, input files are opened
read-only, and detected secret values are never printed (always [REDACTED]).

Exit codes:
  0  scan finished, no finding at or above --fail-on
  1  at least one finding at or above --fail-on (default: high)
  2  input/usage error, malformed JSON, duplicate JSON key, or incomplete scan

Defensive use only: check configuration files you own or are authorized to review.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any

VERSION = "1.0.0-lite"
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
SEVERITY_RANK = {"MEDIUM": 1, "HIGH": 2}

RULES = {
    "LITE001": ("HIGH", "Hardcoded secret or plaintext token"),
    "LITE002": ("HIGH", "Exposed network binding or unencrypted remote endpoint"),
    "LITE003": ("HIGH", "Overbroad filesystem scope or shell/interpreter wrapper"),
    "LITE004": ("MEDIUM", "Unpinned package or container image"),
}


class InputError(Exception):
    """Unreadable, malformed, or unsupported input (exit code 2)."""


# --------------------------------------------------------------------------- #
# JSON loading
# --------------------------------------------------------------------------- #
class _DuplicateKey(ValueError):
    pass


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _DuplicateKey(key[:40])
        out[key] = value
    return out


def _reject_constant(name: str) -> Any:
    raise ValueError("non-standard JSON constant " + name)


def load_config(path: str) -> Any:
    if not os.path.exists(path):
        raise InputError("file not found: " + path)
    if os.path.isdir(path):
        raise InputError("path is a directory, expected a JSON file: " + path)
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:  # read-only
            text = fh.read()
    except OSError as exc:
        raise InputError("cannot read file: %s (%s)" % (path, exc.strerror or "error"))
    except UnicodeDecodeError:
        raise InputError("file is not valid UTF-8 text: " + path)
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)
    except _DuplicateKey as exc:
        raise InputError("duplicate JSON key '%s' (rejected so an overwritten value cannot escape the scan)" % exc)
    except json.JSONDecodeError as exc:
        raise InputError("invalid JSON at line %d column %d: %s" % (exc.lineno, exc.colno, exc.msg))
    except ValueError as exc:
        raise InputError("invalid JSON: " + str(exc))
    except RecursionError:
        raise InputError("JSON nesting is too deep")


def _looks_like_server(entry: Any) -> bool:
    return isinstance(entry, dict) and any(
        k in entry for k in ("command", "url", "args", "env", "headers", "type", "transport", "serverUrl", "httpUrl")
    )


def extract_servers(data: Any) -> tuple[str, dict[str, Any]]:
    """Return (format_name, server_map) for mcpServers, servers, or a bare map."""
    if not isinstance(data, dict):
        raise InputError("top-level JSON value must be an object")
    for key in ("mcpServers", "servers"):
        if key in data:
            servers = data[key]
            if not isinstance(servers, dict):
                raise InputError("'%s' must be an object mapping server names to entries" % key)
            return key, servers
    if data and all(_looks_like_server(v) for v in data.values()):
        return "bare", data
    if not data:
        return "empty", {}
    raise InputError("no server map found (expected 'mcpServers', 'servers', or a bare map of server entries)")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _basename(cmd: str) -> str:
    name = cmd.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


_PLACEHOLDER_RE = re.compile(
    r"""^\s*(?:
        \$\{?[A-Za-z_][A-Za-z0-9_:.\-]*\}?      # $VAR, ${VAR}, ${env:VAR}
      | \{\{\s*[^{}]+?\s*\}\}                   # {{template}}
      | <[^<>\s][^<>]*>                         # <your-token>
      | %[A-Za-z_][A-Za-z0-9_]*%                # %VAR%
      | \[?(?:REDACTED|PLACEHOLDER|CHANGEME)\]?
    )\s*$""",
    re.VERBOSE | re.IGNORECASE,
)


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER_RE.match(value))


def _strings_in(value: Any, path: str):
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from _strings_in(item, "%s[%d]" % (path, i))
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings_in(v, "%s.%s" % (path, k))


def _arg_list(entry: dict[str, Any]) -> list[str]:
    args = entry.get("args", [])
    if isinstance(args, str):
        return args.split()
    if isinstance(args, list):
        return [a if isinstance(a, str) else json.dumps(a) for a in args]
    return []


# --------------------------------------------------------------------------- #
# LITE001 - hardcoded secrets
# --------------------------------------------------------------------------- #
_SECRET_KEY_RE = re.compile(
    r"(secret|token|passw(?:or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|"
    r"auth|credential|bearer|signing[_-]?key)",
    re.IGNORECASE,
)
_NON_SECRET_KEY_RE = re.compile(r"(url|uri|endpoint|host|path|file|type|enabled|timeout)", re.IGNORECASE)

_TOKEN_SHAPES: list[tuple[str, "re.Pattern[str]"]] = [
    ("sk- style API key", re.compile(r"\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_\-]{16,}")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("Slack token", re.compile(r"\bxox[abpers]-[A-Za-z0-9\-]{10,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Bearer credential", re.compile(r"\bBearer\s+([A-Za-z0-9._\-~+/=]{16,})", re.IGNORECASE)),
]
_URL_USERINFO_RE = re.compile(r"\b[a-z][a-z0-9+.\-]*://([^/\s:@]+):([^/\s@]+)@", re.IGNORECASE)
_ASSIGN_RE = re.compile(
    r"(?:^|[\s,;&?])-{0,2}([A-Za-z0-9_.\-]*(?:secret|token|passw(?:or)?d|api[_-]?key|apikey|access[_-]?key)"
    r"[A-Za-z0-9_.\-]*)\s*[=:]\s*(\"[^\"]*\"|'[^']*'|\S+)",
    re.IGNORECASE,
)


def _token_shape(value: str) -> str | None:
    for label, rx in _TOKEN_SHAPES:
        m = rx.search(value)
        if not m:
            continue
        if label == "Bearer credential" and is_placeholder(m.group(1)):
            continue
        return label
    return None


def _secret_finding(server: str, field: str, why: str) -> dict[str, Any]:
    return {
        "rule": "LITE001",
        "severity": "HIGH",
        "server": server,
        "field": field,
        "message": why + "; value is [REDACTED]",
        "evidence": "[REDACTED]",
        "remediation": "Remove the literal value and reference a secret from the environment or a secret "
                       "manager (e.g. \"${API_TOKEN}\"). Rotate the credential if the file was ever committed or shared.",
    }


def check_secrets(server: str, entry: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    flagged: set[str] = set()

    def add(field: str, why: str) -> None:
        if field not in flagged:
            flagged.add(field)
            findings.append(_secret_finding(server, field, why))

    def walk_map(obj: Any, path: str) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kp = "%s.%s" % (path, k)
                if isinstance(v, str):
                    key_secret = bool(_SECRET_KEY_RE.search(str(k))) and not _NON_SECRET_KEY_RE.search(str(k))
                    if key_secret and v.strip():
                        tail = re.sub(r"^\s*(?:bearer|basic|token)\s+", "", v, flags=re.IGNORECASE)
                        if not is_placeholder(v) and not is_placeholder(tail):
                            add(kp, "literal value under secret-like key '%s'" % k)
                            continue
                    shape = _token_shape(v)
                    if shape:
                        add(kp, "value matches a known token format (%s)" % shape)
                else:
                    walk_map(v, kp)
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                walk_map(item, "%s[%d]" % (path, i))

    for section in ("env", "headers"):
        if section in entry:
            walk_map(entry[section], section)

    for path, s in _strings_in(entry, ""):
        field = path.lstrip(".")
        if field in flagged:
            continue
        shape = _token_shape(s)
        if shape:
            add(field, "value matches a known token format (%s)" % shape)
            continue
        m = _URL_USERINFO_RE.search(s)
        if m and not is_placeholder(m.group(2)):
            add(field, "URL contains inline credentials (user:password@host)")
            continue
        for am in _ASSIGN_RE.finditer(s):
            val = am.group(2).strip("\"'")
            if val and not is_placeholder(val):
                add(field, "inline assignment to secret-like name '%s'" % am.group(1))
                break

    args = _arg_list(entry)
    for i, a in enumerate(args[:-1]):
        if a.startswith("-") and "=" not in a:
            flag = a.lstrip("-")
            if _SECRET_KEY_RE.search(flag) and not _NON_SECRET_KEY_RE.search(flag):
                nxt = args[i + 1]
                if nxt and not nxt.startswith("-") and not is_placeholder(nxt):
                    add("args[%d]" % (i + 1), "literal value passed after secret-like flag '%s'" % a)
    return findings


# --------------------------------------------------------------------------- #
# LITE002 - network exposure
# --------------------------------------------------------------------------- #
_BIND_ALL_RE = re.compile(r"(?<![\d.])0\.0\.0\.0(?!\.?\d)")
_BIND_V6_RES = [
    re.compile(r"\[::\](?!\d)"),                                    # [::] or [::]:port
    re.compile(r"(?:^|[\s=\"(,])::(?:$|[\s\"'),]|:\d)"),            # bare :: or host=::
]
_HTTP_URL_RE = re.compile(r"\bhttp://(?:[^/\s@\"']*@)?(\[[^\]]+\]|[^/\s:?#\"']+)", re.IGNORECASE)


def _is_loopback(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h in {"localhost", "[::1]", "::1"} or h.startswith("127.") or h.endswith(".localhost")


def _binds_all_v6(s: str) -> bool:
    return s.strip() in ("::", "[::]") or any(rx.search(s) for rx in _BIND_V6_RES)


def check_network(server: str, entry: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for path, s in _strings_in(entry, ""):
        field = path.lstrip(".")
        v4 = bool(_BIND_ALL_RE.search(s))
        if v4 or _binds_all_v6(s):
            findings.append({
                "rule": "LITE002", "severity": "HIGH", "server": server, "field": field,
                "message": "binds to all network interfaces (%s)" % ("0.0.0.0" if v4 else "::"),
                "evidence": "0.0.0.0" if v4 else "::",
                "remediation": "Bind local MCP servers to 127.0.0.1 / ::1 unless remote access is explicitly "
                               "required and protected by authentication and network controls.",
            })
        for m in _HTTP_URL_RE.finditer(s):
            host = m.group(1)
            if _is_loopback(host):
                continue
            findings.append({
                "rule": "LITE002", "severity": "HIGH", "server": server, "field": field,
                "message": "unencrypted http:// remote endpoint (host '%s')" % host[:80],
                "evidence": "http://" + host[:80],
                "remediation": "Use https:// for remote MCP endpoints so credentials and tool traffic are "
                               "not sent in cleartext.",
            })
    return findings


# --------------------------------------------------------------------------- #
# LITE003 - overbroad scope / shell wrappers
# --------------------------------------------------------------------------- #
_ROOTS = {"/", "//", "~", "~/", "$HOME", "${HOME}", "$HOME/", "${HOME}/", "%USERPROFILE%", "%HOMEPATH%",
          "/home", "/home/", "/Users", "/Users/", "/root", "/root/", "/etc", "/etc/", "file:///", "*", "/*"}
_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[\\/]?$")
_TRAVERSAL_RE = re.compile(r"(?:^|[\\/=:\s])\.\.(?:[\\/]|$)")
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}
_CMD_SHELLS = {"cmd"}
_PS_SHELLS = {"powershell", "pwsh"}
_INTERPRETERS = {"python", "python3", "node", "perl", "ruby"}
_SCOPE_FIX = ("Scope the server to the specific project directory it needs (e.g. /absolute/path/to/project) "
              "and avoid '..' path segments.")
_SHELL_FIX = ("Launch the server directly instead of through a shell or interpreter wrapper, so arguments "
              "cannot be re-parsed as shell code.")


def _overbroad(p: str) -> str | None:
    q = p.strip().strip("\"'")
    if not q:
        return None
    if "://" in q and not q.lower().startswith("file:///"):
        return None
    if q in _ROOTS:
        return "system or home root '%s'" % q
    if _DRIVE_ROOT_RE.match(q):
        return "drive root '%s'" % q
    if _TRAVERSAL_RE.search(q):
        return "parent-directory traversal ('..')"
    return None


def _shell_wrapper(prog: str, rest: list[str]) -> str | None:
    low = [a.lower() for a in rest]
    if prog in _SHELLS and "-c" in low:
        return "%s -c" % prog
    if prog in _CMD_SHELLS and "/c" in low:
        return "cmd /c"
    if prog in _PS_SHELLS and any(a in ("-command", "-c", "-encodedcommand") for a in low):
        return "%s -Command" % prog
    if prog in _INTERPRETERS and any(a in ("-c", "-e", "--eval") for a in low):
        return "%s inline code" % prog
    return None


def check_scope(server: str, entry: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    command = entry.get("command") if isinstance(entry.get("command"), str) else ""
    args = _arg_list(entry)

    def add(field: str, msg: str, evidence: str, fix: str) -> None:
        findings.append({"rule": "LITE003", "severity": "HIGH", "server": server, "field": field,
                         "message": msg, "evidence": evidence, "remediation": fix})

    cparts = command.split()
    if len(cparts) > 1:
        w = _shell_wrapper(_basename(cparts[0]), cparts[1:])
        if w:
            add("command", "command runs through a shell/interpreter wrapper (%s)" % w, w, _SHELL_FIX)
    elif cparts:
        w = _shell_wrapper(_basename(cparts[0]), args)
        if w:
            add("args", "server is launched through a shell/interpreter wrapper (%s)" % w, w, _SHELL_FIX)

    for i, a in enumerate(args):
        toks = a.split()
        if len(toks) > 1:
            w = _shell_wrapper(_basename(toks[0]), toks[1:])
            if w:
                add("args[%d]" % i, "argument contains a shell/interpreter wrapper (%s)" % w, w, _SHELL_FIX)
        cand = a.split("=", 1)[1] if a.startswith("-") and "=" in a else a
        if cand.startswith("-"):
            continue
        for piece in ([cand] if len(toks) <= 1 else toks):
            why = _overbroad(piece)
            if why:
                add("args[%d]" % i, "overbroad filesystem scope: " + why, piece.strip("\"'")[:60], _SCOPE_FIX)
                break

    if command and _TRAVERSAL_RE.search(command):
        add("command", "command path uses parent-directory traversal ('..')", command[:60], _SCOPE_FIX)

    env = entry.get("env")
    if isinstance(env, dict):
        for k, v in env.items():
            if isinstance(v, str) and re.search(r"(root|dir|path|folder|workspace|allowed)", str(k), re.IGNORECASE):
                why = _overbroad(v)
                if why:
                    add("env.%s" % k, "overbroad filesystem scope: " + why, v.strip()[:60], _SCOPE_FIX)
    return findings


# --------------------------------------------------------------------------- #
# LITE004 - unpinned packages / images
# --------------------------------------------------------------------------- #
_NPM_RUNNERS = {"npx", "bunx", "pnpx"}
_PY_RUNNERS = {"uvx"}
_EXACT_SEMVER_RE = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
_PY_EXACT_RE = re.compile(r"^==\s*v?\d+(?:\.\d+)*(?:[.\-+][0-9A-Za-z.\-]+)?$")
_DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "-w", "--workdir", "-u",
                       "--user", "--network", "--net", "--mount", "--entrypoint", "--label", "-l", "--env-file",
                       "--platform", "--add-host", "--pull", "-h", "--hostname", "--memory", "-m", "--cpus",
                       "--restart"}
_PIN_FIX = ("Pin an exact version (e.g. pkg@1.2.3 or tool==1.2.3) or an image digest (@sha256:...) from a "
            "source you reviewed, so a new upstream release cannot silently change what runs.")


def _split_npm_spec(spec: str) -> str | None:
    if spec.startswith("@"):
        at = spec.find("@", 1)
        return None if at == -1 else spec[at + 1:]
    return spec.split("@", 1)[1] if "@" in spec else None


def _pin_problem(version: str | None, python: bool) -> str | None:
    if version is None or version.strip() == "":
        return "no version pinned"
    v = version.strip()
    if v.lower().lstrip("=") in ("latest", "*", "next", "canary"):
        return "floating version '%s'" % v
    if _EXACT_SEMVER_RE.match(v) or (python and _PY_EXACT_RE.match(v)):
        return None
    return "version '%s' is not an exact pin" % v[:30]


def _runner_package(runner: str, rargs: list[str]) -> tuple[int, str] | None:
    value_flags = {"-p", "--package", "-c", "--call", "--python", "--from", "--with", "--index",
                   "--default-index", "--index-url"}
    if runner in _PY_RUNNERS and "from" in rargs:
        j = rargs.index("from")
        return (j + 1, rargs[j + 1]) if j + 1 < len(rargs) else None
    i = 0
    while i < len(rargs):
        a = rargs[i]
        if a in value_flags:
            if a in ("-p", "--package", "--from"):
                return (i + 1, rargs[i + 1]) if i + 1 < len(rargs) else None
            i += 2
            continue
        if a.startswith("-") and a != "-":
            i += 1
            continue
        return i, a
    return None


def _image_problem(ref: str) -> str | None:
    if "@sha256:" in ref:
        return None
    last = ref.rsplit("/", 1)[-1]
    if ":" not in last:
        return "image '%s' has no tag or digest (defaults to :latest)" % ref[:60]
    if last.rsplit(":", 1)[1].lower() == "latest":
        return "image '%s' uses the floating :latest tag" % ref[:60]
    return None


def check_pinning(server: str, entry: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    command = entry.get("command") if isinstance(entry.get("command"), str) else ""
    args = _arg_list(entry)

    def add(field: str, msg: str, evidence: str) -> None:
        findings.append({"rule": "LITE004", "severity": "MEDIUM", "server": server, "field": field,
                         "message": msg, "evidence": evidence, "remediation": _PIN_FIX})

    scans: list[tuple[str, str | None, list[str]]] = [(_basename(command) if command else "", None, args)]
    if command and _basename(command.split()[0]) in _SHELLS | _CMD_SHELLS | _PS_SHELLS:
        for i, a in enumerate(args):
            toks = a.split()
            if toks:
                scans.append((_basename(toks[0]), "args[%d]" % i, toks[1:]))

    for runner, inline_field, rargs in scans:
        if runner in _NPM_RUNNERS | _PY_RUNNERS:
            found = _runner_package(runner, rargs)
            if not found or not found[1]:
                continue
            idx, spec = found
            if runner in _PY_RUNNERS:
                m = re.match(r"^([A-Za-z0-9_.\-\[\]]+)(.*)$", spec)
                version = m.group(2) if m and m.group(2) else None
                if version and version.startswith("@"):
                    version = version[1:]
                problem = _pin_problem(version, python=True)
            else:
                problem = _pin_problem(_split_npm_spec(spec), python=False)
            if problem:
                add(inline_field or "args[%d]" % idx, "%s runs '%s': %s" % (runner, spec[:60], problem), spec[:60])
        elif runner == "docker":
            low = [a.lower() for a in rargs]
            sub = next((s for s in ("run", "create") if s in low), None)
            if sub is None:
                continue
            i = low.index(sub) + 1
            while i < len(rargs):
                a = rargs[i]
                if a in _DOCKER_VALUE_FLAGS:
                    i += 2
                    continue
                if a.startswith("-"):
                    i += 1
                    continue
                problem = _image_problem(a)
                if problem:
                    add(inline_field or "args[%d]" % i, "docker " + problem, a[:60])
                break
    return findings


# --------------------------------------------------------------------------- #
# Scan and reporting
# --------------------------------------------------------------------------- #
def scan(data: Any, source: str) -> dict[str, Any]:
    fmt, servers = extract_servers(data)
    findings: list[dict[str, Any]] = []
    inspected, skipped = 0, []
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            skipped.append(str(name))
            continue
        inspected += 1
        for check in (check_secrets, check_network, check_scope, check_pinning):
            findings.extend(check(str(name), entry))
    order = {r: i for i, r in enumerate(RULES)}
    findings.sort(key=lambda f: (f["server"], order[f["rule"]], f["field"]))
    status = "NO SERVERS CONFIGURED" if not servers else ("INCOMPLETE" if skipped else "COMPLETE")
    counts = {"HIGH": sum(f["severity"] == "HIGH" for f in findings),
              "MEDIUM": sum(f["severity"] == "MEDIUM" for f in findings)}
    return {"tool": "check_mcp_lite", "version": VERSION, "file": source, "format": fmt, "status": status,
            "inspected": inspected, "skipped": skipped, "counts": counts, "findings": findings}


def render_text(r: dict[str, Any]) -> str:
    out = ["check_mcp_lite %s - offline read-only MCP config check (Lite: 4 rules)" % r["version"],
           "File:   %s" % r["file"],
           "Format: %s | Status: %s | Inspected: %d | Skipped: %d"
           % (r["format"], r["status"], r["inspected"], len(r["skipped"])), ""]
    if r["skipped"]:
        out += ["WARNING: skipped non-object server entries: %s (review manually; not counted as clean)"
                % ", ".join(r["skipped"]), ""]
    if not r["findings"]:
        out.append({"COMPLETE": "No findings from the 4 Lite checks. This is not a guarantee of security; review manually.",
                    "NO SERVERS CONFIGURED": "No servers configured in this file."}.get(
                        r["status"], "No findings in inspected entries, but the scan is INCOMPLETE."))
    for f in r["findings"]:
        out += ["[%s] %s  server=%s  field=%s" % (f["severity"], f["rule"], f["server"], f["field"]),
                "    %s" % f["message"], "    evidence: %s" % f["evidence"], "    fix: %s" % f["remediation"], ""]
    out.append("Summary: %d HIGH, %d MEDIUM" % (r["counts"]["HIGH"], r["counts"]["MEDIUM"]))
    return "\n".join(out) + "\n"


def exit_code_for(report: dict[str, Any], fail_on: str) -> int:
    if report["status"] == "INCOMPLETE":
        return EXIT_ERROR
    if fail_on == "none":
        return EXIT_OK
    threshold = SEVERITY_RANK[fail_on.upper()]
    return EXIT_FINDINGS if any(SEVERITY_RANK[f["severity"]] >= threshold for f in report["findings"]) else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="check_mcp_lite.py",
        description="Offline, read-only lite checker for MCP client config files (4 heuristic rules). "
                    "Defensive use on configs you own or are authorized to review.",
        epilog="Exit codes: 0 = nothing at/above --fail-on, 1 = findings at/above --fail-on, "
               "2 = input/usage error, malformed JSON, duplicate key, or incomplete scan.",
    )
    p.add_argument("config", nargs="?", help="path to an MCP client config JSON file")
    p.add_argument("--json", action="store_true", help="print a JSON report instead of text")
    p.add_argument("--fail-on", choices=["none", "medium", "high"], default="high",
                   help="exit 1 if any finding is at or above this severity (default: high)")
    p.add_argument("--list-rules", action="store_true", help="print the 4 Lite rules and exit")
    p.add_argument("--version", action="version", version="check_mcp_lite " + VERSION)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_rules:
        for rid, (sev, desc) in RULES.items():
            print("%s  %-6s  %s" % (rid, sev, desc))
        return EXIT_OK
    if not args.config:
        parser.print_usage(sys.stderr)
        print("error: missing CONFIG path", file=sys.stderr)
        return EXIT_ERROR
    try:
        report = scan(load_config(args.config), args.config)
    except InputError as exc:
        if args.json:
            print(json.dumps({"tool": "check_mcp_lite", "version": VERSION, "file": args.config,
                              "status": "ERROR", "error": str(exc)}, indent=2))
        else:
            print("error: " + str(exc), file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        sys.stdout.write(render_text(report))
    return exit_code_for(report, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
