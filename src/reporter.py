import json
import os
from datetime import datetime
from typing import List, Dict

COLORS = {
    "CRITICAL": "\033[91m",  # Red
    "HIGH": "\033[93m",      # Yellow
    "MEDIUM": "\033[96m",    # Cyan
    "LOW": "\033[92m",       # Green
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
}


def print_cli_summary(alerts: List[Dict], total_events: int) -> None:
    print(
        f"\n{COLORS['BOLD']}================ LOGSENTINEL TRIAGE SUMMARY ================{COLORS['RESET']}")
    print(f"Total Events Parsed : {total_events}")
    print(f"Total Alerts Fired  : {len(alerts)}")

    if not alerts:
        print("\nNo suspicious activity detected.")
        return

    print("-" * 60)
    for idx, alert in enumerate(alerts, start=1):
        sev = alert["severity"]
        color = COLORS.get(sev, "")
        reset = COLORS["RESET"]
        print(
            f"[{idx}] {color}[{sev}]{reset} {alert['name']} "
            f"({alert['rule_id']} | MITRE {alert['mitre_id']})"
        )
        print(f"    Source IP  : {alert['source_ip']}")
        print(
            f"    Timeframe  : {alert['first_seen']} -> {alert['last_seen']}")
        print(f"    Details    : {alert['details']}")
        print(f"    Remediation: {alert['remediation']}\n")


def export_json(alerts: List[Dict], output_path: str) -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    payload = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "alert_count": len(alerts),
        "alerts": alerts,
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_markdown(alerts: List[Dict], total_events: int, output_path: str) -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        counts[a["severity"]] = counts.get(a["severity"], 0) + 1

    lines = [
        "# LogSentinel — Security Incident Report",
        "",
        f"**Generated:** {timestamp}  ",
        f"**Total Events Analyzed:** {total_events}  ",
        f"**Total Alerts Triggered:** {len(alerts)}",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | :---: |",
        f"| CRITICAL | {counts['CRITICAL']} |",
        f"| HIGH | {counts['HIGH']} |",
        f"| MEDIUM | {counts['MEDIUM']} |",
        f"| LOW | {counts['LOW']} |",
        "",
        "## Detected Incidents",
        "",
    ]

    for idx, alert in enumerate(alerts, start=1):
        lines.extend([
            f"### {idx}. [{alert['severity']}] {alert['name']} (`{alert['rule_id']}`)",
            "",
            f"- **MITRE ATT&CK:** `{alert['mitre_id']}` ({alert['mitre_tactic']})",
            f"- **Source IP:** `{alert['source_ip']}`",
            f"- **Event Count:** {alert['event_count']}",
            f"- **Timeframe:** `{alert['first_seen']}` → `{alert['last_seen']}`",
            f"- **Summary:** {alert['details']}",
            f"- **Recommended Remediation:** {alert['remediation']}",
            "",
            "**Sample Log Evidence:**",
            "```text",
            *alert["evidence"],
            "```",
            "",
        ])

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
