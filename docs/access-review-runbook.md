# Access Review Runbook

## Purpose

Review security settings, administrative controls, and user access across SaaS platforms and internal systems.

## Review Inputs

- User export from SaaS platform.
- Role or group assignment export.
- MFA status.
- Last login date.
- Employment status.
- Business owner.

## High-Risk Findings

- Admin without MFA.
- Terminated worker with active access.
- Stale administrator account.
- Missing business owner for privileged account.
- Shared or unowned service account.
- Excessive privilege compared with job function.

## Workflow Command

```powershell
python src/security_ops.py access-review data/access_review.csv --out out/access_review.json
```

## Remediation Order

1. Disable non-active workers immediately.
2. Suspend or downgrade admin access without MFA.
3. Confirm business need for stale admin access.
4. Assign owners to service accounts.
5. Remove unused accounts.
6. Document accepted exceptions.

## Evidence To Preserve

- Source export name and timestamp.
- Review criteria.
- Findings.
- Owner approvals.
- Remediation tickets.
- Exception approvals.
- Final review sign-off.
