# Agent instructions for vyos-onecontext

OpenNebula contextualization for VyOS Sagitta (1.4.x LTS) router images. Routers are stateless by default: all
configuration derives from OpenNebula context variables on every boot.

## Branches and docs

- Default branch is `sagitta` (VyOS 1.4.x LTS, active development), not `main` or `default`.
- `legacy/equuleus` (VyOS 1.3.x) is maintenance only.
- Key docs: `docs/design.md` (architecture and design decisions), `docs/context-reference.md` (context variable schemas
  and examples), and `docs/relay-design.md` / `docs/relay-requirements.md` (VRF-based relay routing).

## VyOS Sagitta syntax

Target **Sagitta 1.4.x LTS**, not Equuleus 1.3.x. Common differences that break boot if written in Equuleus syntax:

- NAT interface: `outbound-interface name 'eth0'` (not `outbound-interface eth0`)
- Static routes: `route X interface Y` (not `interface-route X next-hop-interface Y`)
- Firewall zones: `firewall zone` (not `zone-policy zone`)
- OSPF: `interface X area Y` (not `area Y network X`)
- NTP uses chrony and requires explicit `allow-client` for server mode

## Python conventions

- `src/vyos_onecontext/models/`: Pydantic models for context variable validation; use validators for complex parsing,
  especially JSON context variables (e.g., `DHCP_JSON`, `NAT_JSON`, `ROUTES_JSON`).
- `src/vyos_onecontext/generators/`: one generator per config domain. Generators return `list[str]` of VyOS Sagitta
  command strings; Python applies them transactionally through `VyOSConfigSession` (`src/vyos_onecontext/wrapper.py`),
  not by executing commands directly in shell.
- All functions in `src/` must have type hints (`mypy src/` runs in strict mode with `disallow_untyped_defs = true`).
- New context patterns need corresponding test fixtures in `tests/` (and integration fixtures in
  `tests/integration/contexts/` plus `.github/test-mapping.yml` when applicable).

## Shell conventions

- Shell dialects differ by script: `scripts/vyos-onecontext-boot.sh` uses POSIX `/bin/sh`, legacy `vyos-vmcontext.sh`
  uses `/usr/bin/vbash`, and test scripts under `tests/integration/` use `/bin/bash`.
- Boot entry point is `/config/scripts/vyos-postconfig-bootup.script` (VyOS boot hook, not systemd), which invokes
  `/opt/vyos-onecontext/boot.sh` (installed from `scripts/vyos-onecontext-boot.sh`).
- Boot and config execution must run with `vyattacfg` group membership (re-exec with `sg vyattacfg`), never `sudo`,
  which breaks manual VyOS configuration sessions.
- Check command exit codes, log errors to syslog, and keep config application transactional (all-or-nothing) so partial
  configs cannot leave security gaps.
- All shell scripts must pass `shellcheck`; scope any `shellcheck disable=SCXXXX` sparingly with justification.

## Development and checks

```bash
uv sync --group dev   # Install dependencies
just check            # Run CI gate (ruff check, mypy src/, pytest)
just fmt-check        # Check Python formatting (just fmt to format)
```

CI also builds a test image with Packer and runs QEMU integration tests for affected fixtures (selected via
`.github/test-mapping.yml`).

## Commits

Use conventional commits with a scope: `type(scope): brief description` (e.g., `feat(generator): ...`,
`fix(parser): ...`). Common scopes: `generator`, `parser`, `model`, `cli`, `test`, `packer`, `ci`, `docs`.

## AI disclosure

Disclose AI-generated content that humans will read and might attribute to a person: GitHub issues, PR descriptions,
review/issue comments, documentation files, and substantive commit messages. Use a `Co-Authored-By:` trailer for
commits and a brief closing note for comments, issues and docs; name the tool and model when known. No disclosure is
needed for source code, config files, trivial edits, or mechanical git operations.

## Reviewing PRs

- Only comment when confident (>80%) an issue exists. VyOS Sagitta syntax can be subtle; ask when unsure whether
  something is intentional.
- Label findings **CRITICAL** (blocks merge: VyOS syntax errors breaking router boot, firewall or zone security gaps,
  missing context input validation, incorrect network configs), **IMPORTANT** (missing validation, inadequate test or
  fixture coverage, Pydantic model inconsistencies), or **SUGGESTION**.
- CI already runs `ruff`, `mypy`, `pytest`, and QEMU integration tests. Do not duplicate findings those tools catch;
  name the tool instead (e.g., `ruff format`, `mypy`, `shellcheck`).
- Focus on Sagitta 1.4.x command correctness, stateless router assumptions, transactional error handling, input
  sanitization, and matching test fixtures.
- For PRs over 10 files or 400 lines, note that and suggest a second review pass.
