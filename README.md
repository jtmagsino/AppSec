# Claude Security Skills for AI-Built Apps

Two Claude skills that audit and harden vibe-coded / AI-generated applications. Both are aligned with:

- OWASP Top 10:2025
- OWASP Top 10 for LLM Applications 2026 and the OWASP Top 10 for Agentic Applications 2026
- NIST SP 800-218 (SSDF) and SP 800-218A
- CISA Secure by Design and the CISA KEV catalog

Both skills also check the declared stack and versions for end-of-life status, patch level and known CVEs.

| Skill | Report | Use when |
|---|---|---|
| [`vibe-code-hardening`](skills/vibe-code-hardening/SKILL.md) | Full PDF assessment (~10 pages): scorecards, per-finding evidence, roadmap, appendices | Audits, compliance evidence, detailed remediation |
| [`appsentinel`](skills/appsentinel/SKILL.md) | 2–3 page PDF snapshot: verdict, top actions, one findings table | Quick pre-deploy checks, management summaries |

Both write a `findings.json` holding the full detail, which is also used for re-tests.

## Install

- **Claude app (claude.ai / desktop):** zip a skill folder (for example `skills/appsentinel`) and upload it under Settings → Capabilities → Skills.
- **Claude Code:** copy the folders into `~/.claude/skills/` (personal) or `.claude/skills/` in a project.

## Usage

```
Run AppSentinel on this folder and generate the PDF.
Stack:
- Runtime: .NET 8.0.21 | Framework: ASP.NET Core 8.0 MVC
- Data: EF Core 8.0.10, SQL Server 2022 CU15
- Hosting: IIS 10 / Windows Server 2022
- Exposure: internet-facing
```

Use "vibe-code-hardening" or "full security assessment" to get the long report.

## Layout

```
skills/
├── vibe-code-hardening/
│   ├── SKILL.md
│   ├── references/   (OWASP Top 10 detail, AI-coding pitfalls, supply-chain checklist)
│   └── scripts/scan_codebase.py
└── appsentinel/
    └── SKILL.md      (self-contained)
```

## Notes

- Standards baseline verified November 2026. SSDF v1.2 is still a draft and is labelled as one.
- Reports say an app was *assessed against* these standards. They are not certifications.
- For defensive use only, on code you own or are authorized to test.
- `scan_codebase.py` still prints OWASP 2021 category labels. `SKILL.md` maps them to the 2025 IDs.

Maintained by JTMagsino.
