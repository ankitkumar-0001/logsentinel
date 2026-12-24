import re
import yaml
from collections import defaultdict
from typing import List, Dict

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class DetectionEngine:
    def __init__(self, rules_path: str):
        with open(rules_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        self.rules = {rule["id"]: rule for rule in data.get("rules", [])}

    def analyze_auth_events(self, events: List[Dict]) -> List[Dict]:
        alerts = []
        failed_by_ip = defaultdict(list)
        accepted_by_ip = defaultdict(list)

        for event in events:
            if event["status"] == "Failed":
                failed_by_ip[event["ip"]].append(event)
            elif event["status"] == "Accepted":
                accepted_by_ip[event["ip"]].append(event)

        # SSH-001: Brute Force
        rule = self.rules.get("SSH-001")
        if rule:
            for ip, fails in failed_by_ip.items():
                if len(fails) >= rule["threshold"]:
                    alerts.append(self._build_alert(
                        rule=rule,
                        source_ip=ip,
                        count=len(fails),
                        first_seen=fails[0]["timestamp"],
                        last_seen=fails[-1]["timestamp"],
                        evidence=[f["raw"] for f in fails[:3]],
                        details=f"{len(fails)} failed SSH attempts targeting user(s): {', '.join(sorted({f['user'] for f in fails}))}"
                    ))

        # SSH-002: Password Spraying
        rule = self.rules.get("SSH-002")
        if rule:
            for ip, fails in failed_by_ip.items():
                unique_users = sorted({f["user"] for f in fails})
                if len(unique_users) >= rule["threshold"]:
                    alerts.append(self._build_alert(
                        rule=rule,
                        source_ip=ip,
                        count=len(unique_users),
                        first_seen=fails[0]["timestamp"],
                        last_seen=fails[-1]["timestamp"],
                        evidence=[f["raw"] for f in fails[:3]],
                        details=f"Targeted {len(unique_users)} distinct usernames: {', '.join(unique_users)}"
                    ))

        # SSH-003: Potential Compromised Account (Failed attempts followed by Accepted login)
        rule = self.rules.get("SSH-003")
        if rule:
            for ip, accepts in accepted_by_ip.items():
                fails = failed_by_ip.get(ip, [])
                if len(fails) >= rule["threshold"]:
                    last_accept = accepts[-1]
                    alerts.append(self._build_alert(
                        rule=rule,
                        source_ip=ip,
                        count=len(fails) + len(accepts),
                        first_seen=fails[0]["timestamp"],
                        last_seen=last_accept["timestamp"],
                        evidence=[fails[-1]["raw"], last_accept["raw"]],
                        details=f"Successful login as '{last_accept['user']}' after {len(fails)} failed attempts."
                    ))

        return alerts

    def analyze_web_events(self, events: List[Dict]) -> List[Dict]:
        alerts = []
        not_found_by_ip = defaultdict(list)

        # Signature-based rules (SQLi & Path Traversal)
        for rule_id in ("WEB-001", "WEB-002"):
            rule = self.rules.get(rule_id)
            if not rule:
                continue
            compiled = [re.compile(p) for p in rule.get("patterns", [])]
            hits_by_ip = defaultdict(list)

            for event in events:
                if any(regex.search(event["uri"]) for regex in compiled):
                    hits_by_ip[event["ip"]].append(event)

            for ip, hits in hits_by_ip.items():
                alerts.append(self._build_alert(
                    rule=rule,
                    source_ip=ip,
                    count=len(hits),
                    first_seen=hits[0]["timestamp"],
                    last_seen=hits[-1]["timestamp"],
                    evidence=[h["raw"] for h in hits[:3]],
                    details=f"Matched {len(hits)} malicious request(s) via User-Agent: {hits[0]['user_agent']}"
                ))

        # WEB-003: Directory Brute-Force / Scanning (HTTP 404 spike)
        rule = self.rules.get("WEB-003")
        if rule:
            for event in events:
                if event["status"] == 404:
                    not_found_by_ip[event["ip"]].append(event)

            for ip, misses in not_found_by_ip.items():
                if len(misses) >= rule["threshold"]:
                    alerts.append(self._build_alert(
                        rule=rule,
                        source_ip=ip,
                        count=len(misses),
                        first_seen=misses[0]["timestamp"],
                        last_seen=misses[-1]["timestamp"],
                        evidence=[m["raw"] for m in misses[:3]],
                        details=f"{len(misses)} HTTP 404 responses detected (User-Agent: {misses[0]['user_agent']})"
                    ))

        return alerts

    def _build_alert(self, rule, source_ip, count, first_seen, last_seen, evidence, details) -> Dict:
        return {
            "rule_id": rule["id"],
            "name": rule["name"],
            "severity": rule["severity"],
            "mitre_id": rule["mitre_id"],
            "mitre_tactic": rule["mitre_tactic"],
            "source_ip": source_ip,
            "event_count": count,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "details": details,
            "evidence": evidence,
            "remediation": rule["remediation"],
        }

    @staticmethod
    def sort_alerts(alerts: List[Dict]) -> List[Dict]:
        return sorted(alerts, key=lambda a: SEVERITY_ORDER.get(a["severity"], 99))
