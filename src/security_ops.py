import argparse
import csv
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


HIGH_RISK_PHISHING_SIGNALS = {
    "credential_capture",
    "wallet_seed_request",
    "malware_download",
    "domain_lookalike",
    "brand_impersonation",
}

MEDIUM_RISK_PHISHING_SIGNALS = {
    "suspicious_login_collection",
    "fake_support",
    "airdrop_lure",
    "social_impersonation",
}

BUG_BOUNTY_SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "informational": 0,
}

ADMIN_ROLES = {"owner", "admin", "super_admin", "billing_admin"}


def read_csv(path):
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_output(data, out_path):
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.suffix.lower() == ".md":
        out.write_text(data, encoding="utf-8")
    else:
        out.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")


def split_signals(value):
    return {item.strip() for item in value.split(";") if item.strip()}


def score_phishing_alert(alert):
    signals = split_signals(alert.get("signals", ""))
    score = 0
    reasons = []

    for signal in sorted(signals):
        if signal in HIGH_RISK_PHISHING_SIGNALS:
            score += 35
            reasons.append(signal)
        elif signal in MEDIUM_RISK_PHISHING_SIGNALS:
            score += 18
            reasons.append(signal)

    if alert.get("target", "").lower() in {"employees", "community", "developers"}:
        score += 10
        reasons.append("sensitive_target")

    if alert.get("reported_by", "").lower() in {"brand_monitoring", "employee"}:
        score += 5
        reasons.append("trusted_report_source")

    if score >= 60:
        severity = "high"
        action = "escalate_to_security_lead_and_request_takedown"
    elif score >= 30:
        severity = "medium"
        action = "investigate_and_monitor"
    else:
        severity = "low"
        action = "log_and_close_if_no_new_evidence"

    return {
        "alert_id": alert["alert_id"],
        "indicator": alert["indicator"],
        "severity": severity,
        "score": score,
        "reasons": reasons,
        "recommended_action": action,
    }


def triage_phishing(path):
    alerts = read_csv(path)
    return {
        "generated_at": now(),
        "workflow": "phishing_brand_abuse_triage",
        "results": [score_phishing_alert(alert) for alert in alerts],
    }


def access_review(path):
    rows = read_csv(path)
    findings = []
    for row in rows:
        role = row["role"].lower()
        mfa_enabled = row["mfa_enabled"].lower() == "true"
        last_login_days = int(row["last_login_days"])
        business_owner = row["business_owner"].strip()
        issues = []

        if role in ADMIN_ROLES and not mfa_enabled:
            issues.append("admin_without_mfa")
        if role in ADMIN_ROLES and last_login_days > 45:
            issues.append("stale_admin_access")
        if last_login_days > 90:
            issues.append("inactive_user")
        if not business_owner:
            issues.append("missing_business_owner")
        if row["employment_status"].lower() != "active":
            issues.append("non_active_worker_has_access")

        if issues:
            findings.append(
                {
                    "user": row["user"],
                    "system": row["system"],
                    "role": row["role"],
                    "issues": issues,
                    "recommended_action": access_action(issues),
                }
            )

    return {
        "generated_at": now(),
        "workflow": "access_governance_review",
        "findings": findings,
        "summary": dict(Counter(issue for finding in findings for issue in finding["issues"])),
    }


def access_action(issues):
    if "non_active_worker_has_access" in issues:
        return "disable_account_immediately"
    if "admin_without_mfa" in issues:
        return "require_mfa_or_suspend_admin_role"
    if "stale_admin_access" in issues:
        return "confirm_business_need_or_downgrade_role"
    if "inactive_user" in issues:
        return "disable_or_recategorize_access"
    return "assign_owner_and_review"


def bug_bounty(path):
    reports = read_json(path)
    results = []
    for report in reports:
        severity = normalize_severity(report["severity"])
        duplicate = report.get("duplicate_of") not in {"", None}
        complete = bool(report.get("asset")) and bool(report.get("impact")) and bool(report.get("reproduction_steps"))
        needs_internal_owner = severity in {"critical", "high", "medium"} and not duplicate

        results.append(
            {
                "report_id": report["report_id"],
                "title": report["title"],
                "severity": severity,
                "asset": report.get("asset", "unknown"),
                "status": "duplicate" if duplicate else "ready_for_triage" if complete else "needs_more_information",
                "needs_internal_owner": needs_internal_owner,
                "sla": bounty_sla(severity),
                "researcher_response": researcher_response(severity, duplicate, complete),
            }
        )

    results.sort(key=lambda item: BUG_BOUNTY_SEVERITY_ORDER[item["severity"]], reverse=True)
    return {
        "generated_at": now(),
        "workflow": "bug_bounty_operations",
        "results": results,
    }


def normalize_severity(value):
    severity = value.strip().lower()
    if severity not in BUG_BOUNTY_SEVERITY_ORDER:
        return "informational"
    return severity


def bounty_sla(severity):
    return {
        "critical": "same_day",
        "high": "1_business_day",
        "medium": "3_business_days",
        "low": "5_business_days",
        "informational": "best_effort",
    }[severity]


def researcher_response(severity, duplicate, complete):
    if duplicate:
        return "Thank researcher, link to existing report internally, and close as duplicate."
    if not complete:
        return "Request reproduction steps, affected asset, expected impact, and proof of concept."
    if severity in {"critical", "high"}:
        return "Acknowledge quickly, notify security lead, assign owner, and begin remediation tracking."
    return "Acknowledge, validate impact, assign owner if accepted, and track through remediation."


def weekly_summary(phishing_path, access_path, bounty_path):
    phishing = triage_phishing(phishing_path)
    access = access_review(access_path)
    bounty = bug_bounty(bounty_path)

    high_phishing = [item for item in phishing["results"] if item["severity"] == "high"]
    access_findings = access["findings"]
    owner_needed = [item for item in bounty["results"] if item["needs_internal_owner"]]

    lines = [
        "# Weekly Security Operations Summary",
        "",
        f"Generated: {now()}",
        "",
        "## Executive Summary",
        "",
        f"- High-risk phishing or brand-abuse alerts: {len(high_phishing)}",
        f"- Access review findings requiring remediation: {len(access_findings)}",
        f"- Bug bounty reports needing an internal owner: {len(owner_needed)}",
        "",
        "## Recommended Focus",
        "",
    ]

    if high_phishing:
        lines.append("- Prioritize takedown and stakeholder notification for high-risk brand abuse.")
    if access_findings:
        lines.append("- Clear admin-without-MFA, stale admin, and non-active worker access first.")
    if owner_needed:
        lines.append("- Assign engineering or product owners for accepted bounty reports.")
    if not any([high_phishing, access_findings, owner_needed]):
        lines.append("- No urgent remediation items were identified in the sample data.")

    lines.extend(
        [
            "",
            "## Evidence Files",
            "",
            "- Phishing triage JSON",
            "- Access review JSON",
            "- Bug bounty triage JSON",
            "- This weekly summary",
            "",
        ]
    )
    return "\n".join(lines)


def now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def main():
    parser = argparse.ArgumentParser(description="Security operations workflow toolkit.")
    subcommands = parser.add_subparsers(dest="command", required=True)

    phishing_parser = subcommands.add_parser("triage-phishing")
    phishing_parser.add_argument("path")
    phishing_parser.add_argument("--out", default="out/phishing_triage.json")

    access_parser = subcommands.add_parser("access-review")
    access_parser.add_argument("path")
    access_parser.add_argument("--out", default="out/access_review.json")

    bounty_parser = subcommands.add_parser("bug-bounty")
    bounty_parser.add_argument("path")
    bounty_parser.add_argument("--out", default="out/bug_bounty_triage.json")

    weekly_parser = subcommands.add_parser("weekly-summary")
    weekly_parser.add_argument("phishing_path")
    weekly_parser.add_argument("access_path")
    weekly_parser.add_argument("bounty_path")
    weekly_parser.add_argument("--out", default="out/weekly_summary.md")

    args = parser.parse_args()
    if args.command == "triage-phishing":
        data = triage_phishing(args.path)
    elif args.command == "access-review":
        data = access_review(args.path)
    elif args.command == "bug-bounty":
        data = bug_bounty(args.path)
    else:
        data = weekly_summary(args.phishing_path, args.access_path, args.bounty_path)

    write_output(data, args.out)
    print(args.out)


if __name__ == "__main__":
    main()
