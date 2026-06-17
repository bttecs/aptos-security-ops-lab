# Phishing and Brand-Abuse Runbook

## Purpose

Provide a repeatable process for triaging phishing, impersonation, scam, and brand-abuse alerts affecting employees, developers, community members, or the Aptos brand.

## Intake Sources

- Brand-monitoring platforms such as Sublime, Doppel, or equivalent tooling.
- Employee reports.
- Community reports.
- Security mailbox submissions.
- Social media monitoring.

## Triage Steps

1. Record the alert source, timestamp, reporter, indicator, target audience, and screenshots where available.
2. Identify signals:
   - credential capture
   - wallet seed phrase request
   - malware download
   - lookalike domain
   - fake support flow
   - social impersonation
   - airdrop or token lure
3. Score the alert using `python src/security_ops.py triage-phishing data/phishing_alerts.csv`.
4. Escalate high-risk alerts to the Security Lead.
5. If credible, open a takedown or abuse request with the registrar, host, platform, or brand-protection vendor.
6. Notify affected internal stakeholders when employees, developers, or community members are targeted.
7. Preserve evidence in the case record.

## Escalation Criteria

Escalate immediately when any of the following are present:

- credential collection
- wallet seed phrase request
- malware delivery
- convincing Aptos brand impersonation
- employee SSO or SaaS login spoofing
- broad community targeting

## Closure Criteria

- Indicator is confirmed benign or unrelated, or
- Takedown request is submitted and tracked, or
- Security Lead accepts the residual risk, or
- Alert is merged into an existing incident or campaign.

## Evidence To Preserve

- Alert source and timestamp.
- Indicator and screenshots.
- DNS, hosting, registrar, or platform details.
- Triage score and reasons.
- Escalation and takedown communications.
- Final disposition.
