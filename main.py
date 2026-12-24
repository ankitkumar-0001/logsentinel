import argparse
from src.parsers import parse_auth_log, parse_web_log
from src.detector import DetectionEngine
from src.reporter import print_cli_summary, export_json, export_markdown


def main():
    parser = argparse.ArgumentParser(
        description="LogSentinel: Python Detection Engineering & Log Analyzer"
    )
    parser.add_argument("--auth", help="Path to Linux auth.log file")
    parser.add_argument("--web", help="Path to Nginx/Apache access.log file")
    parser.add_argument(
        "--rules",
        default="rules/detections.yaml",
        help="Path to YAML detection rules (default: rules/detections.yaml)",
    )
    parser.add_argument(
        "--out-md",
        default="reports/incident_report.md",
        help="Output path for Markdown incident report",
    )
    parser.add_argument(
        "--out-json",
        default="reports/alerts.json",
        help="Output path for JSON alert feed",
    )

    args = parser.parse_args()

    if not args.auth and not args.web:
        parser.error("Provide at least one log file using --auth or --web.")

    engine = DetectionEngine(args.rules)
    all_alerts = []
    total_events = 0

    if args.auth:
        auth_events = parse_auth_log(args.auth)
        total_events += len(auth_events)
        all_alerts.extend(engine.analyze_auth_events(auth_events))

    if args.web:
        web_events = parse_web_log(args.web)
        total_events += len(web_events)
        all_alerts.extend(engine.analyze_web_events(web_events))

    sorted_alerts = engine.sort_alerts(all_alerts)

    print_cli_summary(sorted_alerts, total_events)
    export_json(sorted_alerts, args.out_json)
    export_markdown(sorted_alerts, total_events, args.out_md)

    print(f"Reports saved to:\n  - {args.out_md}\n  - {args.out_json}\n")


if __name__ == "__main__":
    main()
