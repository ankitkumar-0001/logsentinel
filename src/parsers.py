import re
from typing import List, Dict

AUTH_LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+"
    r"(?P<status>Failed|Accepted)\s+(?P<method>\S+)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port\s+(?P<port>\d+)"
)

WEB_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<uri>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
)


def parse_auth_log(filepath: str) -> List[Dict]:
    events = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, start=1):
            match = AUTH_LOG_PATTERN.match(line.strip())
            if match:
                event = match.groupdict()
                event["line_num"] = line_num
                event["raw"] = line.strip()
                events.append(event)
    return events


def parse_web_log(filepath: str) -> List[Dict]:
    events = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line_num, line in enumerate(f, start=1):
            match = WEB_LOG_PATTERN.match(line.strip())
            if match:
                event = match.groupdict()
                event["status"] = int(event["status"])
                event["line_num"] = line_num
                event["raw"] = line.strip()
                events.append(event)
    return events
