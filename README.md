# Aptos Security Operations Lab

Portfolio project built from the Aptos Foundation Security Analyst job description.

This repository demonstrates hands-on security operations workflows for a remote-first blockchain organization: phishing and brand-abuse triage, bug bounty coordination, SaaS access reviews, and recurring operational security hygiene.

## Why This Project Exists

Aptos is a people-first blockchain focused on safe, scalable access to decentralized assets. A Security Analyst in that environment needs to coordinate fast-moving security workflows across technical and non-technical teams while keeping evidence, follow-up, and remediation organized.

This lab turns that job description into a working GitLab project.

## What It Demonstrates

- Phishing, impersonation, scam, and brand-abuse triage.
- Bug bounty intake, severity routing, researcher communication, and remediation tracking.
- User access reviews across SaaS and internal systems.
- Security setting and administrative-control hygiene checks.
- Repeatable evidence generation for weekly security operations.
- Clear written communication templates for stakeholders.
- GitLab CI for basic validation and regression checks.

## Quick Start

```powershell
cd aptos-security-ops-lab
python -m unittest discover -s tests
python src/security_ops.py triage-phishing data/phishing_alerts.csv
python src/security_ops.py access-review data/access_review.csv
python src/security_ops.py bug-bounty data/bug_bounty_reports.json
python src/security_ops.py weekly-summary data/phishing_alerts.csv data/access_review.csv data/bug_bounty_reports.json
```

Generated analyst-ready output is written to `out/`.

## Repository Structure

```text
aptos-security-ops-lab/
  .gitlab-ci.yml
  README.md
  data/
    access_review.csv
    bug_bounty_reports.json
    phishing_alerts.csv
  docs/
    access-review-runbook.md
    bug-bounty-runbook.md
    phishing-brand-abuse-runbook.md
    stakeholder-comms.md
  policies/
    security-ops-control-map.md
  src/
    security_ops.py
  templates/
    bug-bounty-response.md
    phishing-escalation.md
    access-review-remediation.md
  tests/
    test_security_ops.py
```

## Job Description Mapping

| Aptos Responsibility | Project Artifact |
| --- | --- |
| Triage phishing, impersonation, scams, brand abuse | `triage-phishing` CLI, sample alert data, phishing runbook |
| Coordinate bug bounty operations | `bug-bounty` CLI, response templates, bug bounty runbook |
| Conduct user access reviews | `access-review` CLI, remediation template, access review runbook |
| Review SaaS settings and admin controls | access review risk rules and control map |
| Support operational security workflows | weekly summary generation and GitLab CI |
| Communicate across stakeholders | templates and stakeholder communication guide |

## Example Output

```text
HIGH    aptos-airdrop[.]claims      credential_capture + brand_impersonation
MEDIUM  aptos-support[.]help        suspicious_login_collection
LOW     social mention              no credential collection
```

## Portfolio Talking Points

- Built a security operations workflow toolkit aligned to phishing response, bug bounty coordination, access governance, and operational security hygiene.
- Automated repeatable analyst tasks using deterministic Python logic and sample evidence data.
- Created runbooks and communication templates for technical and non-technical stakeholders.
- Added CI validation to keep security workflow logic testable and maintainable.

## Security Note

This is a simulated lab. It does not contain real Aptos data, real user access records, real researcher submissions, or live threat-intelligence integrations.
