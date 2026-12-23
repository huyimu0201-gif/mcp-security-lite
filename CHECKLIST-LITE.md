# MCP Security Lite: 12-Point Self-Check

A short, bookmark-friendly review list for MCP client configurations and the agents that use them.
Tick each item for configs you own or are authorized to review. Defensive use only.

## 1. Identity & Secrets

- [ ] **No literal credentials in config.** Every API key, token, or password field holds an environment or secret-manager reference (for example `${SERVICE_TOKEN}`), never the value itself.
- [ ] **One credential per server, least privilege.** Each MCP server gets its own credential, scoped to the minimum permissions it needs, so one leak does not unlock everything.
- [ ] **Old secrets are rotated.** Any token that was ever committed, pasted into chat, or shared in a screenshot is treated as exposed and replaced.
- [ ] **Configs stay out of version control when they hold secrets.** Personal MCP config files are git-ignored, or checked in only with placeholders.

## 2. Network & Transport

- [ ] **Local servers listen on loopback.** Servers you run yourself bind to `127.0.0.1` or `::1`, not `0.0.0.0` or `::`, unless remote access is intentional and protected.
- [ ] **Remote endpoints use HTTPS.** Any non-loopback MCP endpoint is reached over `https://`, so tokens and tool traffic are not sent in cleartext.
- [ ] **Remote servers are identified and trusted.** You know who operates each remote MCP server, and how your client authenticates to it, before connecting an agent.

## 3. Permissions & Scope

- [ ] **Filesystem access is limited to the project.** File-oriented servers are pointed at the specific project directory, not `/`, `~`, `$HOME`, a drive root, or paths containing `../`.
- [ ] **Servers launch directly.** Commands call the server binary or package runner itself, not `bash -c`, `sh -c`, `cmd /c`, or `powershell -Command` wrappers.
- [ ] **Destructive or external actions need a human.** Sending, deleting, paying, deploying, or publishing actions require explicit approval enforced outside the model.

## 4. Supply Chain & Response

- [ ] **Packages and images are pinned.** `npx` / `uvx` packages use exact versions (no `@latest`, no bare names), and container images use a fixed tag or digest from a source you reviewed.
- [ ] **You know how to cut access fast.** You know where to disable each MCP server and which credentials to revoke, and you have tried it once before you need it.

---

*Defensive note: this list is a starting point for review, not a certification. A ticked box means you checked, not that the setup is provably secure.*

Want the deeper version? The Full Kit v1.0 adds a 25-point printable checklist, a 16-page PDF playbook, a 13-rule offline auditor, CI workflow, incident drill worksheet, and a starter MCP policy: [FULL_KIT_URL]
