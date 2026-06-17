# Bug Bounty Operations Runbook

## Purpose

Coordinate day-to-day bug bounty operations: researcher communication, issue tracking, internal owner assignment, remediation follow-up, duplicate handling, and reporting.

## Intake Steps

1. Confirm the report is in scope.
2. Validate that the report includes:
   - affected asset
   - impact
   - reproduction steps
   - proof of concept
   - researcher contact through the program platform
3. Check for duplicates.
4. Assign severity using the program policy.
5. Route accepted reports to the correct internal owner.

## SLA Targets

| Severity | Initial Handling |
| --- | --- |
| Critical | Same day |
| High | 1 business day |
| Medium | 3 business days |
| Low | 5 business days |
| Informational | Best effort |

## Workflow Command

```powershell
python src/security_ops.py bug-bounty data/bug_bounty_reports.json --out out/bug_bounty_triage.json
```

## Researcher Communication Principles

- Be clear, concise, and respectful.
- Acknowledge valid work quickly.
- Ask for missing evidence without implying bad faith.
- Do not disclose internal implementation details unnecessarily.
- Keep status updates predictable.

## Internal Follow-Up

Track each accepted report through:

- owner assignment
- severity confirmation
- remediation plan
- target fix date
- fix validation
- researcher retest, if applicable
- closure and reward decision
