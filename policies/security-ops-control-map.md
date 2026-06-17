# Security Operations Control Map

This map connects the project to practical security program controls that a Security Analyst would help operate.

| Workflow | Control Objective | Evidence |
| --- | --- | --- |
| Phishing and brand abuse | Identify, triage, and escalate credible threats to users and brand trust. | `out/phishing_triage.json`, runbook, escalation template |
| Bug bounty operations | Track researcher reports from intake through internal remediation. | `out/bug_bounty_triage.json`, response template, issue tracker references |
| Access governance | Confirm least privilege and remove inappropriate access. | `out/access_review.json`, remediation template, owner approvals |
| SaaS security settings | Review admin roles, MFA coverage, stale accounts, and ownership. | access review export and findings |
| Operational hygiene | Produce recurring summaries and follow-up evidence. | `out/weekly_summary.md`, GitLab CI artifacts |
| Stakeholder communication | Coordinate across technical and non-technical stakeholders. | `docs/stakeholder-comms.md`, templates |

## Core Concepts Demonstrated

- phishing triage
- brand abuse response
- least privilege
- MFA enforcement
- access review follow-through
- vulnerability disclosure handling
- severity routing
- remediation tracking
- evidence generation
- remote-first written communication

## Web3 Threat Patterns Included

- fake airdrops
- wallet seed phrase collection
- support impersonation
- lookalike domains
- community social impersonation
- developer-targeted credential collection
