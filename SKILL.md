---
name: "vibe-code-hardening"
description: "Audits and hardens vibe-coded / AI-generated apps against OWASP Top 10:2025, OWASP LLM & Agentic Top 10 2026, NIST SSDF (800-218/218A) and CISA Secure by Design, verifies the declared stack and versions (EOL, patch level, known CVEs/KEV), then generates a standards-mapped PDF security report."
---

# Vibe Code Hardening

A security audit workflow for applications substantially written by an AI coding tool. The core insight: AI-generated code is optimized to *look correct and run without errors*, not to be secure by default. It reliably reproduces the same gaps — missing authorization checks, permissive CORS, hardcoded secrets, string-built SQL, swallowed exceptions, no rate limiting, unvetted dependencies — because none of them show up as bugs during normal development. They show up when someone attacks the app.

This skill closes that gap and produces evidence a security team, auditor, or manager can act on: every finding is tied to an OWASP category, CWE, NIST SSDF task, and CISA Secure by Design goal, and the audit ends with a PDF report.

## Standards baseline (verified November 2026)

| Standard | Status | Role in this audit |
|---|---|---|
| **OWASP Top 10:2025** | Final (released Nov 2025, finalized Jan 2026) | Primary finding taxonomy for all apps |
| **OWASP Top 10 for LLM Applications 2026** | Final (Aug 4, 2026) | Apps that embed an LLM (chat, RAG, summarizers, AI features) |
| **OWASP Top 10 for Agentic Applications 2026** (ASI01–ASI10) | Final (Dec 2025) | Apps with agents/tools/MCP, **and** the coding agent that built the app |
| **NIST SP 800-218 SSDF v1.1** | Final | Process-control mapping for every finding |
| **NIST SP 800-218 Rev.1 (SSDF v1.2)** | Initial public draft (Dec 2025) | Cite as "draft" — adds PO.6 continuous improvement, PW.10 reliable updates, RV.1.2 testing of default configs |
| **NIST SP 800-218A** (SSDF GenAI Community Profile) | Final (Jul 2024) | When the app trains, fine-tunes, hosts, or ships AI models |
| **NIST AI RMF 1.0 + AI 600-1**, **NIST IR 8596 Cyber AI Profile** | Final / preliminary draft | Governance context only — cite in the report's governance section, not per finding |
| **CISA Secure by Design** principles + **Pledge** (7 goals) + SbD Alerts | Current | Secure-by-default expectations; "eliminate entire classes of vulnerability" |
| **CISA/NCSC Guidelines for Secure AI System Development** | Current | Secure design → development → deployment → operation for AI features |
| **CISA + Five Eyes "Careful Adoption of Agentic AI Services"** | May 2026 | Five agentic risk categories: privilege, design & configuration, behavioral, structural, accountability |
| **CISA KEV catalog** | Live | Dependency/CVE prioritization |

There is no separate OWASP "vibe coding Top 10." AI-coding-specific risks are mapped onto the lists above (mostly A03:2025 supply chain, the LLM/ASI lists, and SSDF PO.3/PO.5/PW.7). If this skill is being used well after November 2026, spend one quick search confirming none of these have been superseded; if a draft has gone final, use the final IDs. Always label drafts as drafts in the report.

**Language matters:** say the app was *assessed against* or is *aligned with* these standards. Never state it is "compliant" or "certified" — none of these documents is a certification scheme, and the audit is a point-in-time review.

## Workflow

### Step 1: Scope the audit and classify the app

Infer what you can from the codebase before asking anything; ask only when genuinely ambiguous (e.g., a monorepo with an unclear target). Capture this as **assessment metadata** — it becomes the report's scope page:

- App name, version/commit SHA, and the technology stack with exact versions (Step 1b).
- Scope: whole repo, a directory, or a specific PR/diff.
- Lifecycle: pre-launch, or live with real users/data. Data sensitivity (PII, payments, credentials, health, internal corporate data).
- **App profile** — decides which checklists apply:
  - `web` — every app.
  - `llm` — calls an LLM API, does RAG, renders model output, stores embeddings.
  - `agentic` — the app's AI can call tools/functions/MCP servers, run code, or act on the user's behalf.
- **Build profile** — how AI was used to build it: which tool, whether a coding agent had shell/MCP/repo-write access, whether rules files (`.cursorrules`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`) or MCP configs exist in the repo. This feeds the SSDF PO.3/PO.5 and ASI checks.

Only audit code the user owns or is authorized to assess.

### Step 1b: Declare and verify the stack and versions

Versions decide a lot: which CVEs apply, whether the platform still gets security patches, and which secure-by-default features exist. So the audit starts from an explicit stack inventory.

**Accept a declared stack.** The user may list the stack in the prompt. Any format is fine; this one is easiest to parse and worth suggesting when the user asks how to specify it:

```
Stack:
- Runtime: .NET 8.0.21
- Framework: ASP.NET Core 8.0 (MVC + Razor Pages)
- Data: EF Core 8.0.10, SQL Server 2022 CU15
- Frontend: React 18.3.1, Vite 5.4.10
- Web server / hosting: IIS 10 on Windows Server 2022
- Auth: Microsoft Entra ID via Microsoft.Identity.Web 3.2.0
- AI: OpenAI .NET SDK 2.1.0
- Exposure: internet-facing | internal only
```

**Detect what wasn't declared.** If the user gives no stack, or only part of it, detect it from the repo rather than asking. Where to look:

| Ecosystem | Version sources (most authoritative first) |
|---|---|
| .NET | `packages.lock.json`, `*.csproj` (`TargetFramework`, `PackageReference`), `Directory.Packages.props`, `global.json`, `web.config` (hosting model), `dotnet list package --include-transitive` |
| Node / JS | `package-lock.json` / `pnpm-lock.yaml` / `yarn.lock`, then `package.json`; runtime from `.nvmrc`, `engines`, `.node-version` |
| Python | `poetry.lock` / `uv.lock` / pinned `requirements.txt`, `pyproject.toml`; runtime from `.python-version`, `runtime.txt` |
| Java | `pom.xml`, `build.gradle(.kts)`, Gradle/Maven wrapper versions |
| PHP / Go / Ruby | `composer.lock`, `go.mod` (+ `go` directive), `Gemfile.lock` |
| Containers / infra | Dockerfile `FROM` tags (watch for `latest`), `docker-compose.yml` images, Terraform/Bicep SKUs, CI runner images |

**Reconcile declared vs. detected.** The code is the source of truth: lockfile beats manifest range beats declaration. A range like `^4.17.1` is not a version; use the lockfile, and note a missing lockfile under A03:2025. When the declaration and the code disagree (declared .NET 8 but a `.csproj` targets `net6.0`), report the detected version, say so in the stack table, and raise an Info finding if the drift matters. Runtime patch level on the server (e.g. the installed ASP.NET Core Hosting Bundle on IIS) can't be read from the repo; if the user didn't declare it, mark it `Unknown` and ask them to confirm with `dotnet --list-runtimes` on the host.

**Check each component's version risk.** Build one row per runtime, framework, major library, database, web server, and OS/base image:

- **Support status:** look up the release line's end-of-life date. WebFetch `https://endoflife.date/api/<product>.json` (slugs such as `dotnet`, `nodejs`, `python`, `django`, `spring-boot`, `angular`, `nextjs`, `php`, `laravel`, `mssqlserver`, `postgresql`, `mysql`, `windows-server`) or the vendor's lifecycle page; the workspace shell usually can't reach these sites, so use WebFetch/WebSearch. Status values: `Supported`, `Ending soon` (EOL within 6 months), `EOL`, `Unknown`. Don't rely on memory for EOL dates; release lines go EOL every year.
- **Patch level:** compare to the latest patch in the same release line (the endoflife.date `latest` field). Being behind on patches is a finding even while the line is supported.
- **Known vulnerabilities at the exact version:** packages via SCA (`dotnet list package --vulnerable --include-transitive`, `npm audit`, `pip-audit`, `osv-scanner`); runtimes and frameworks via the vendor's security advisories or `https://api.osv.dev/v1/vulns/<CVE-or-GHSA-id>`. Check every CVE against the CISA KEV catalog. Examples of version-specific issues this catches: ASP.NET Core Kestrel request smuggling CVE-2025-55315 (fixed in 8.0.21 / 9.0.10), React Server Components RCE CVE-2025-55182 (react-server-dom-* 19.0.0, 19.1.0, 19.1.1 and 19.2.0; fixed in 19.0.1 / 19.1.2 / 19.2.1, and inherited by Next.js App Router), and the Next.js middleware authorization bypass CVE-2025-29927. Verify current details before citing any CVE; advisories get revised.
- **Turn version risk into findings.** EOL, unpatched, or vulnerable components are findings under A03:2025 (CWE-1104 for unmaintained/EOL components, CWE-1395 for a dependency with known vulnerabilities). The fix names the target version: the latest patch in the same line first (`8.0.20 → 8.0.21+`), then a planned upgrade to a supported line if the current one is EOL.

**Tailor the rest of the audit to these versions.** Recommend fixes with APIs that exist in the detected version, such as the built-in `AddRateLimiter` middleware on ASP.NET Core 7+ instead of a third-party package, `AutoValidateAntiforgeryTokenAttribute` for MVC, or Express 5 rather than Express 4 error-handling patterns. Don't report weaknesses the version already prevents by default, and do flag secure defaults the code has turned off.

### Step 2: Run automated signal (fast, then verify)

**2a. Bundled heuristic scanner.**

```bash
python3 scripts/scan_codebase.py <project-root>
```

Its category labels still use **2021 IDs** — translate them when writing findings:

| Scanner label (2021) | Report as (2025) |
|---|---|
| A01 Broken Access Control | A01:2025 Broken Access Control |
| A02 Cryptographic Failures / Secrets | A04:2025 Cryptographic Failures (hardcoded credentials: also A07:2025) |
| A03 Injection | A05:2025 Injection |
| A05 Security Misconfiguration | A02:2025 Security Misconfiguration |
| A06 Vulnerable Components | A03:2025 Software Supply Chain Failures |
| A07 Identification & Auth Failures | A07:2025 Authentication Failures |
| A08 Software & Data Integrity | A08:2025 Software or Data Integrity Failures |
| A10 SSRF | A01:2025 Broken Access Control (SSRF merged into A01) |

**2b. AI-era supplemental patterns** the bundled scanner doesn't cover. Run from the project root:

```bash
G="grep -rnIE --exclude-dir=node_modules --exclude-dir=.venv --exclude-dir=venv --exclude-dir=dist --exclude-dir=build --exclude-dir=.next --exclude-dir=.git"
# Secrets with known provider prefixes
$G '(sk-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|AIza[0-9A-Za-z_-]{35}|xox[bpa]-[0-9A-Za-z-]{10,}|sk_live_[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})' .
# Secrets exposed to the browser bundle
$G '(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)[A-Z_]*(SECRET|SERVICE_ROLE|PRIVATE|TOKEN|PASSWORD)' .
$G -i 'service_role' --include=*.js --include=*.jsx --include=*.ts --include=*.tsx --include=*.vue --include=*.svelte .
# BaaS authorization disabled (Supabase RLS / Firebase rules)
$G -i 'disable row level security|allow read, write: if true|"\.(read|write)": *true' .
# A10:2025 mishandled exceptional conditions: swallowed errors, fail-open handlers
$G 'except( Exception)?:[[:space:]]*(pass)?$|catch[[:space:]]*(\([^)]*\))?[[:space:]]*\{[[:space:]]*\}|\.catch\(\(\)[[:space:]]*=>[[:space:]]*\{[[:space:]]*\}\)' .
$G -A3 'catch' --include=*.js --include=*.ts . | grep -E 'next\(\)|return true|isAdmin *= *true|authorized *= *true'
# LLM output flowing into dangerous sinks (LLM10:2026 Improper Output Handling)
$G '(eval|exec|Function|innerHTML|dangerouslySetInnerHTML|v-html|subprocess|child_process|execute\(|\.raw\().{0,80}(completion|choices|response\.text|output_text|message\.content|llm|ai_?response)' .
# Untrusted input concatenated into system prompts (LLM01:2026)
$G "role.{0,4}system.{0,120}(\\$\\{|\+ *req|f\"|\.format\()" .
# Coding-agent / MCP configuration and rules files (ASI02/ASI03/ASI04, SSDF PO.5)
find . -path ./node_modules -prune -o \( -name '.mcp.json' -o -path '*/.cursor/mcp.json' -o -path '*/.claude/settings*.json' -o -name '.cursorrules' -o -name 'AGENTS.md' -o -name 'CLAUDE.md' -o -name 'copilot-instructions.md' -o -path '*/.windsurf/*' \) -print
# Hidden Unicode in rules/prompt files ("rules file backdoor" prompt injection)
LC_ALL=C.UTF-8 grep -rlP '[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}]' --include=*.md --include=.cursorrules --include=*.json --exclude-dir=node_modules . 2>/dev/null
# Unpinned / floating dependency versions
grep -nE '"\*"|"latest"|">=' package.json 2>/dev/null; grep -vnE '==|^#|^$|--hash' requirements*.txt 2>/dev/null || true
```

Known gaps in the bundled scanner that these patterns cover: provider-prefixed keys assigned to names like `OPENAI_API_KEY` (its regex needs a word boundary before `api`), SQL built with template literals (`` `DELETE ... ${id}` ``), and A10 fail-open handlers. When reviewing, also read every route definition directly — routes registered without the auth middleware (e.g., a `DELETE` next to an authenticated `GET`) never match any pattern.

```bash
# Template-literal SQL (A05:2025) — not caught by scan_codebase.py
$G '`[[:space:]]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{' .
```

**2c. Supply chain and history tooling** — use what's installed, install lightweight ones if allowed (`pip install pip-audit --break-system-packages`), and record in the report which tools ran:
- SCA: `dotnet list package --vulnerable --include-transitive` and `dotnet list package --outdated`, `npm audit --json`, `pip-audit -f json`, `osv-scanner -r .`, or Dependabot output if the user has it.
- Secrets in git history (not just the working tree): `gitleaks detect --report-format json` or `trufflehog git file://.`; fallback `git log -p | grep -nE '<secret patterns above>'`.
- SBOM: `syft dir:. -o cyclonedx-json` (or `npx @cyclonedx/cyclonedx-npm`, `cyclonedx-py`).
- For each dependency CVE, check whether it is in the CISA KEV catalog — KEV-listed raises severity.

Every hit is a lead, not a finding. Read the surrounding code to confirm exploitability before it goes in the report. False positives happen (e.g., a `password` variable in a test fixture); false negatives happen too (pattern matching can't catch a logically broken access-control check).

### Step 3: Walk OWASP Top 10:2025

Actively hunt for each category — the scanner can't see logic flaws. `references/owasp-web-top10.md` has deeper per-category guidance written against the 2021 numbering; translate with the table in Step 2a. The 2025 categories and what to look for in AI-generated code:

- **A01:2025 Broken Access Control** *(now includes SSRF)* — The #1 vibe-code failure. CRUD routes scaffolded before auth exists; "is logged in" checked but not "owns this record" (IDOR); auth on POST but not DELETE; admin gated only in the UI; Supabase/Firebase tables with RLS off or `if true` rules while the anon key ships in the frontend; server fetching user-supplied URLs with no block on `169.254.169.254`, RFC1918, or localhost.
- **A02:2025 Security Misconfiguration** *(up to #2)* — Debug on, stack traces to clients, wildcard CORS (critical with credentials), missing CSP/HSTS/`X-Content-Type-Options`/`frame-ancestors`, default creds in seeds, `.env`/`.git` served, public storage buckets, dev-mode BaaS settings in prod.
- **A03:2025 Software Supply Chain Failures** *(new; absorbs Vulnerable & Outdated Components)* — Hallucinated/typosquatted ("slopsquatted") packages, unpinned versions, no lockfile, abandoned libraries, unreviewed `postinstall` scripts, CI actions pinned by tag instead of SHA, no SBOM, no SCA — and the AI toolchain itself: untrusted MCP servers, IDE extensions, rules files. Run `references/framework-library-checklist.md`.
- **A04:2025 Cryptographic Failures** — md5/sha1/unsalted hashes for passwords (use argon2id/bcrypt/scrypt), hardcoded keys/JWT secrets, plaintext sensitive columns, HTTP for credentials, `Math.random()` for tokens, hand-rolled crypto.
- **A05:2025 Injection** — String-built SQL/NoSQL, shell with user input, template autoescape off, `dangerouslySetInnerHTML`/`v-html` with unsanitized data, LLM output passed to `eval`/SQL/shell (also LLM10:2026). CISA Secure by Design Alerts single out SQLi, OS command injection, XSS and path traversal as classes to eliminate — fix with safe-by-construction APIs (parameterized queries, argument arrays, auto-escaping templates), not input filters.
- **A06:2025 Insecure Design** — No rate limits on login/reset/OTP/LLM endpoints, client-computed prices or flags, workflow states that can be skipped, no abuse-case thinking. Recommend a short threat model (STRIDE or OWASP Threat Dragon) for the top workflows.
- **A07:2025 Authentication Failures** — Hand-rolled sessions/JWT, `alg` not pinned, tokens that never expire or survive logout/password change, no brute-force protection, no MFA option for admins, weak password policy (follow NIST SP 800-63B: length, breached-password checks, no forced composition rules).
- **A08:2025 Software or Data Integrity Failures** — `pickle`/unsafe YAML/`unserialize` on untrusted data, unsigned updates or plugins, CI running untrusted PR code with secrets, model files loaded in arbitrary-code formats (prefer safetensors).
- **A09:2025 Security Logging & Alerting Failures** — No logging of auth/authorization events, no alert on repeated failures, secrets/tokens or prompts containing PII written to logs, no audit trail for AI-agent actions. If the org runs a SIEM (Wazuh, KUMA, Splunk, Sentinel), recommend structured JSON logs it can ingest.
- **A10:2025 Mishandling of Exceptional Conditions** *(new)* — Empty `catch`/`except: pass`, errors that **fail open** (auth check throws → request allowed), unchecked return values, partial transactions left committed, verbose error messages, unhandled promise rejections crashing the service. AI tools add try/except to "make the error go away" — check what the handler actually does.

If a category truly doesn't apply (no file uploads, no outbound fetches), say so in one line rather than padding.

### Step 4: AI-coding pitfalls and the build pipeline

Read `references/ai-coding-pitfalls.md` (hallucinated packages, secrets in prompts/history, missing auth scaffolding, "disable the check to make it work" defaults, excessive agency, unvalidated input). Then check the **build environment** that produced the code — this is where NIST SSDF and the agentic standards apply to the vibe-coding process itself:

- **Human review of AI output (SSDF PW.7.1/PW.7.2):** Were AI-authored commits/PRs reviewed by a human or gated by SAST/SCA in CI? A giant "initial commit from Lovable/bolt" with no review and no CI is a process finding.
- **Coding-agent privilege (ASI02, ASI03; CISA agentic *privilege* risk; SSDF PO.5.1):** Does the agent config allow unrestricted shell (`Bash(*)`), production credentials, or direct push to main? Recommend least-privilege allowlists, a sandbox/devcontainer, and no prod secrets in the agent's environment.
- **Agentic supply chain (ASI04; A03:2025; SSDF PO.3.2):** MCP servers and extensions from unverified sources, unpinned MCP server versions, rules files with hidden Unicode or instructions to skip security steps.
- **Secrets exposed to the AI (SSDF PS.1.1):** `.env` readable by the agent and pasted into chat history; keys in generated code. Anything ever exposed gets rotated, not just deleted.

### Step 5: LLM and agentic features (only if the profile includes `llm` or `agentic`)

**OWASP Top 10 for LLM Applications 2026** — check each that applies:
- **LLM01 Prompt Injection** — untrusted text (user input, web pages, emails, uploads, RAG chunks) reaching the prompt with authority; no separation of instructions from data; no output policy checks.
- **LLM02 Sensitive Information Disclosure** — PII/secrets in prompts, context, logs, or training data; cross-tenant data in shared context.
- **LLM03 Excessive Agency** — tools broader than the task, destructive actions without confirmation, the agent running with the app's admin credentials.
- **LLM04 Supply Chain** — unverified models, adapters, datasets; pickle-format weights.
- **LLM05 Data and Model Poisoning** — writable RAG sources or feedback loops that feed training.
- **LLM06 Unbounded Consumption** — no per-user token/request quotas, no `max_tokens`, no cost alerting (denial-of-wallet).
- **LLM07 Misinformation** — model output driving decisions without grounding, citation, or human check.
- **LLM08 Hidden Context Exposure** *(was System Prompt Leakage)* — secrets, keys, or authorization logic in system prompts or hidden context; assume all context is discoverable.
- **LLM09 Vector and Embedding Weaknesses** — vector store without tenant isolation or access control.
- **LLM10 Improper Output Handling** — model output rendered as HTML/Markdown with auto-fetching images, executed, or passed to SQL/shell/terminal sinks without encoding.

**OWASP Top 10 for Agentic Applications 2026** — for tool-using/autonomous features:
ASI01 Agent Goal Hijack · ASI02 Tool Misuse & Exploitation · ASI03 Identity & Privilege Abuse · ASI04 Agentic Supply Chain Vulnerabilities · ASI05 Unexpected Code Execution · ASI06 Memory & Context Poisoning · ASI07 Insecure Inter-Agent Communication · ASI08 Cascading Failures · ASI09 Human-Agent Trust Exploitation · ASI10 Rogue Agents.
Controls to verify: least agency (minimum tools and autonomy), per-agent identity with scoped short-lived credentials, human confirmation for irreversible actions, sandboxed code execution, memory provenance/expiry, a kill switch, and an action audit log distinct from user actions.

Also map agentic findings to the **CISA "Careful Adoption of Agentic AI Services"** risk categories: *privilege* (over-broad access), *design & configuration* (unsafe tool wiring, missing guardrails), *behavioral* (goal drift, unexpected actions), *structural* (cascading failures across agents/systems), *accountability* (no audit trail or owner).

If the app trains, fine-tunes, or hosts models, add **NIST SP 800-218A** considerations: provenance and integrity of training/fine-tuning data, protection of model weights as sensitive code, and evaluation of model behavior before release.

### Step 6: Map every finding to the standards

Use this crosswalk. Pick the most specific CWE you can confirm from the code; the SSDF/CISA columns are defaults for the category — adjust when a finding is really a process gap.

| OWASP 2025 | Typical CWEs | NIST SSDF v1.1 tasks | CISA Secure by Design |
|---|---|---|---|
| A01 Broken Access Control | 284, 285, 639, 862, 863, 22, 918 | PW.1.1, PW.5.1, PW.7.2, PW.8.2 | Eliminate classes of vulnerability; secure by default |
| A02 Security Misconfiguration | 16, 209, 489, 942, 1004, 614 | PW.9.1, PW.9.2, RV.1.2 *(v1.2 draft: test default configs)* | Secure by default; default passwords goal |
| A03 Software Supply Chain | 1104, 1357, 829, 494, 506 | PO.3.2, PW.4.1, PW.4.4, PS.3.2, RV.1.1 | Security patches goal; SBOM; KEV prioritization |
| A04 Cryptographic Failures | 327, 328, 330, 319, 798, 916 | PW.5.1, PW.4.1, PS.1.1 | Secure by default |
| A05 Injection | 89, 78, 79, 94, 943, 1336 | PW.5.1, PW.7.2, PW.8.2 | Eliminate classes (SbD Alerts: SQLi, OS command injection, XSS) |
| A06 Insecure Design | 840, 770, 799, 841, 602 | PW.1.1, PW.2.1 | Take ownership of customer security outcomes |
| A07 Authentication Failures | 287, 307, 384, 521, 613, 347, 798 | PW.5.1, PW.9.1 | MFA goal; default passwords goal |
| A08 Software/Data Integrity | 502, 345, 494, 829, 915 | PS.2.1, PS.3.1, PW.4.4 | Security patches goal (signed updates) |
| A09 Logging & Alerting | 778, 532, 117, 223 | PO.5.2, RV.1.1, RV.3.1 | Evidence of intrusions goal |
| A10 Exceptional Conditions | 703, 755, 390, 636, 252 | PW.5.1, PW.8.2 | Eliminate classes of vulnerability |
| Process: no VDP / `security.txt` | — | RV.1.3 | Vulnerability disclosure policy goal; CVEs goal |
| Process: AI code merged unreviewed | — | PW.7.1, PW.7.2, PO.3.2 | Take ownership; radical transparency |
| Process: coding agent over-privileged | 250, 269 | PO.5.1, PS.1.1 | Secure by default (+ CISA agentic *privilege* risk) |
| Stack: EOL / unpatched / vulnerable runtime, framework, DB or base image (A03) | 1104, 1395 | PW.4.4, RV.1.1, RV.2.2 | Security patches goal; KEV prioritization |
| LLM01/LLM10, ASI01/ASI05 | 77, 94, 1426, 1427 | PW.1.1, PW.5.1, PW.8.2 (+800-218A) | CISA/NCSC secure AI system development |
| LLM03, ASI02/ASI03 | 250, 269, 863 | PW.1.1, PW.9.1 | CISA agentic: privilege |

The seven CISA Pledge goals, used in the scorecard: (1) MFA, (2) default passwords, (3) reducing entire classes of vulnerability, (4) security patches, (5) vulnerability disclosure policy, (6) CVEs, (7) evidence of intrusions.

### Step 7: Rate severity and set remediation targets

Severity reflects real exploitability and impact, not category membership. Include a CVSS v4.0 base score only when you can justify every metric; otherwise use this rubric:

| Severity | Meaning | Suggested remediation target |
|---|---|---|
| **Critical** | Remotely exploitable without auth, or leads to RCE, bulk data exposure, account takeover, or a leaked live production secret | Block launch; if live, fix or mitigate within 7 days and rotate secrets immediately |
| **High** | Exploitable with low privilege or user interaction; significant data or integrity impact; KEV-listed dependency | 14–30 days (KEV-listed: ≤14 days, mirroring CISA BOD 22-01 timelines) |
| **Medium** | Defense-in-depth gap with a plausible attack path, or limited impact | 90 days |
| **Low / Info** | Hardening or hygiene; process recommendations | Next planned release |

For stack components: an EOL runtime or framework on an internet-facing app is High (Medium if internal-only); a component with a KEV-listed or Critical CVE that applies to how the app uses it takes that CVE's severity; behind on patches with no known exploitable CVE is Low; `Ending soon` is Info with the EOL date.

These are defaults — use the organization's own vulnerability-management SLAs when the user has them.

### Step 8: Write findings (chat summary + `findings.json`)

Give the user a short posture summary in chat first, naming the Critical/High items — don't bury "auth is missing on six endpoints" under header notes. Then write all findings to `findings.json` in the working directory; it is the single source for the PDF and for re-tests.

```json
{
  "assessment": {
    "app_name": "", "version": "commit SHA or tag", "date": "YYYY-MM-DD",
    "assessor": "Claude (AI-assisted review) for <user/org>",
    "scope": "", "stack_summary": "ASP.NET Core 8 / SQL Server 2022 / IIS 10", "exposure": "internet-facing | internal",
    "profile": ["web", "llm", "agentic"],
    "lifecycle": "pre-launch | production", "data_sensitivity": "",
    "tools_run": ["scan_codebase.py", "pip-audit 2.x", "gitleaks 8.x"],
    "limitations": "Static review; no dynamic testing; point-in-time."
  },
  "stack": [
    {
      "component": ".NET runtime / ASP.NET Core", "category": "runtime",
      "declared_version": "8.0.21", "detected_version": "8.0.20",
      "source": "global.json:3", "latest_patch": "8.0.x",
      "support_status": "Supported | Ending soon | EOL | Unknown", "eol_date": "YYYY-MM-DD",
      "known_vulns": ["CVE-2025-55315"], "kev": false, "finding_ids": ["VCH-004"]
    }
  ],
  "posture_summary": "One paragraph, plain language.",
  "findings": [
    {
      "id": "VCH-001", "title": "", "severity": "Critical", "cvss_v4": null,
      "status": "Open",
      "owasp_2025": "A01:2025 Broken Access Control",
      "owasp_ai": ["LLM03:2026 Excessive Agency"],
      "cwe": ["CWE-639"], "nist_ssdf": ["PW.5.1", "PW.7.2"],
      "cisa_sbd": ["Eliminate entire classes of vulnerability"],
      "location": "src/routes/invoices.ts:42",
      "issue": "What is wrong, plainly.",
      "impact": "Concrete attack scenario.",
      "fix": "Specific code-level fix, with a short snippet where it helps.",
      "evidence": "Code excerpt or tool output (secrets redacted)",
      "target_date": "YYYY-MM-DD"
    }
  ],
  "scorecard": {
    "owasp_top10_2025": {"A01": "Fail", "A02": "Pass", "A03": "Partial"},
    "owasp_llm_2026": {}, "owasp_asi_2026": {},
    "nist_ssdf_groups": {"PO": "Partial", "PS": "Fail", "PW": "Fail", "RV": "Fail"},
    "cisa_pledge_goals": {"MFA": "Fail", "Default passwords": "Pass"}
  },
  "roadmap": {"immediate": ["VCH-001"], "30_days": [], "90_days": []}
}
```

Scorecard values: `Pass` (checked, nothing found), `Partial` (only Medium/Low findings, or partly implemented), `Fail` (any Critical/High), `N/A` (does not apply — say why), `Not assessed` (out of scope or not checkable statically). Redact secrets in `evidence` to the first 4 characters plus `…`.

### Step 9: Generate the PDF security assessment report

Once the findings are written, always produce the PDF — it is the deliverable people forward to managers and auditors. Load the `pdf` skill first (Skill tool), then build with **reportlab** (`pip install reportlab --break-system-packages` if missing) from `findings.json`.

File name: `<app-name>-security-assessment-<YYYY-MM-DD>.pdf` (append `-v2`, `-v3` on re-tests).

Sections, in order:
1. **Cover** — app name, version/commit, assessment date, "Prepared for", classification **CONFIDENTIAL**, and: "AI-assisted security assessment aligned with OWASP Top 10:2025, OWASP LLM & Agentic Top 10 2026, NIST SP 800-218/218A, and CISA Secure by Design."
2. **Executive summary** — posture paragraph, severity count table, a horizontal bar chart of findings by severity, top 3–5 risks in plain language, go / no-go launch recommendation.
3. **Scope & methodology** — metadata, app/build profile, tools run with versions, standards baseline table (with draft labels), limitations.
4. **Technology stack & versions** — the Step 1b inventory: component, declared vs. detected version (mismatches highlighted), source file, latest patch, support status (colored: Supported green, Ending soon amber, EOL red), EOL date, known CVEs (KEV marked), linked finding IDs. End with an upgrade path line for every EOL or unpatched component.
5. **Standards scorecard** — OWASP Top 10:2025 table (category → status → finding IDs); LLM 2026 and ASI 2026 tables only when the profile applies; NIST SSDF practice groups (PO/PS/PW/RV); the seven CISA Pledge goals.
6. **Detailed findings** — one block per finding, Critical → Low: ID, title, severity badge, standards row (OWASP · CWE · SSDF · CISA), location, issue, impact, fix, evidence (monospace), target date.
7. **Remediation roadmap** — Immediate / 30 days / 90 days, with an Owner column left blank for the user.
8. **Appendices** — scanner summary, dependency/SBOM summary, standards references with URLs, disclaimer ("Point-in-time static review; not a certification or attestation of compliance; validate findings with the organization's security team").

Styling: severity colors Critical `#B42318`, High `#D9480F`, Medium `#B7791F`, Low `#2B6CB0`, Info `#5F6B7A`; running header with the app name; footer "CONFIDENTIAL · Page N of M"; tables with repeating header rows; put cell text in `Paragraph`s and evidence in a Courier `Paragraph` with `wordWrap="CJK"` so long paths and one-line code wrap instead of running off the page (plain `XPreformatted` does not wrap). Practical reportlab notes: draw the cover in `onFirstPage` and start the story with `Spacer(1,1), PageBreak()` so body text doesn't print over the cover; get "Page N of M" by building twice (first pass counts pages); wrap short tables plus their heading in `KeepTogether` so a single row doesn't orphan onto the next page.

Verify before delivering: render pages to PNG (`pdftoppm -png -r 60`) and look at the cover, the scorecard, and at least one findings page for overflow, clipped tables, or empty sections. Then send the PDF and `findings.json` with the file-delivery tool (`SendUserFile` / `present_files`). Security findings are sensitive: deliver the PDF as a file and don't publish it as a shareable web page unless the user asks.

### Step 10: Offer to fix, then re-test

Offer to apply fixes directly (via edits or a patch) rather than only describing them. Mechanical hardening (security headers, CORS allowlist, parameterized queries, moving secrets to env vars, pinning dependencies, adding SCA/secret scanning to CI) can just be done. Confirm first before changes touching auth flows, payments, data deletion, database policies (RLS), or anything that could lock users out.

After fixes, re-run Steps 2–3 on the changed areas, update each finding's `status` (`Fixed`, `Mitigated`, `Accepted risk` with the user's rationale, `Open`), and regenerate the PDF as the next version with a change-log table on page 2.

Recommend durable controls so the next AI-generated change doesn't reintroduce the same issues: SAST (Semgrep/CodeQL), SCA, and secret scanning in CI on every PR (SSDF PW.7.2, RV.1.1); branch protection requiring human review of AI-authored PRs; a `SECURITY.md` / `security.txt` disclosure contact (RV.1.3); and a project rules file telling the coding agent to use parameterized queries, server-side authorization, and pinned dependencies.

## Judgment calls

- **Don't manufacture findings.** A clean category is reported as `Pass` with one line on what was checked.
- **Severity follows exploitability.** A missing CSP on a static marketing page is Low; a missing ownership check on an endpoint returning other users' data is Critical.
- **Trust the code over the declaration.** A declared stack sets intent; lockfiles, manifests and image tags show what actually ships. Report both when they differ rather than silently picking one.
- **Separate code findings from process findings.** "No SBOM" or "no VDP" are real SSDF/CISA gaps but go in a process section, not mixed in with injection bugs.
- **Be honest about coverage.** Static review can't prove the absence of logic flaws or runtime misconfiguration; say what wasn't tested (e.g., "no DAST against the deployed site — recommend an authenticated OWASP ZAP scan").
- **Defensive use only.** If asked to find vulnerabilities in order to exploit a system the user doesn't own or isn't authorized to test, decline that framing and offer the defensive review instead.