# LogSentinel — Security Incident Report

**Generated:** 2026-12-24 18:44:38  
**Total Events Analyzed:** 28  
**Total Alerts Triggered:** 6

## Severity Breakdown

| Severity | Count |
| :--- | :---: |
| CRITICAL | 1 |
| HIGH | 4 |
| MEDIUM | 1 |
| LOW | 0 |

## Detected Incidents

### 1. [CRITICAL] Potential Compromised Account (Brute Force Success) (`SSH-003`)

- **MITRE ATT&CK:** `T1078` (Initial Access)
- **Source IP:** `103.42.91.17`
- **Event Count:** 5
- **Timeframe:** `Dec 24 08:40:02` → `Dec 24 08:40:15`
- **Summary:** Successful login as 'ankit' after 4 failed attempts.
- **Recommended Remediation:** Immediately isolate host, terminate active SSH sessions, rotate compromised credentials, and check for persistence.

**Sample Log Evidence:**
```text
Dec 24 08:40:11 prod-web-01 sshd[1204]: Failed password for ankit from 103.42.91.17 port 60120 ssh2
Dec 24 08:40:15 prod-web-01 sshd[1205]: Accepted password for ankit from 103.42.91.17 port 60124 ssh2
```

### 2. [HIGH] SSH Brute Force Attack (`SSH-001`)

- **MITRE ATT&CK:** `T1110.001` (Credential Access)
- **Source IP:** `185.220.101.42`
- **Event Count:** 6
- **Timeframe:** `Dec 24 08:15:10` → `Dec 24 08:15:20`
- **Summary:** 6 failed SSH attempts targeting user(s): root
- **Recommended Remediation:** Block source IP at firewall/fail2ban, disable SSH password authentication, and enforce key-based login.

**Sample Log Evidence:**
```text
Dec 24 08:15:10 prod-web-01 sshd[1045]: Failed password for root from 185.220.101.42 port 44120 ssh2
Dec 24 08:15:12 prod-web-01 sshd[1046]: Failed password for root from 185.220.101.42 port 44122 ssh2
Dec 24 08:15:14 prod-web-01 sshd[1047]: Failed password for root from 185.220.101.42 port 44125 ssh2
```

### 3. [HIGH] SSH Password Spraying (`SSH-002`)

- **MITRE ATT&CK:** `T1110.003` (Credential Access)
- **Source IP:** `45.155.205.88`
- **Event Count:** 4
- **Timeframe:** `Dec 24 08:22:01` → `Dec 24 08:22:13`
- **Summary:** Targeted 4 distinct usernames: admin, deploy, postgres, ubuntu
- **Recommended Remediation:** Block source IP, audit targeted accounts, and implement rate-limiting on port 22.

**Sample Log Evidence:**
```text
Dec 24 08:22:01 prod-web-01 sshd[1102]: Failed password for invalid user admin from 45.155.205.88 port 53210 ssh2
Dec 24 08:22:05 prod-web-01 sshd[1103]: Failed password for invalid user ubuntu from 45.155.205.88 port 53214 ssh2
Dec 24 08:22:09 prod-web-01 sshd[1104]: Failed password for invalid user deploy from 45.155.205.88 port 53219 ssh2
```

### 4. [HIGH] SQL Injection Attempt (`WEB-001`)

- **MITRE ATT&CK:** `T1190` (Initial Access)
- **Source IP:** `91.134.188.21`
- **Event Count:** 2
- **Timeframe:** `24/Dec/2026:09:05:12 +0530` → `24/Dec/2026:09:05:18 +0530`
- **Summary:** Matched 2 malicious request(s) via User-Agent: sqlmap/1.7
- **Recommended Remediation:** Inspect application logs for successful exploitation, enforce parameterized queries, and deploy WAF rules.

**Sample Log Evidence:**
```text
91.134.188.21 - - [24/Dec/2026:09:05:12 +0530] "GET /login?user=admin'%20OR%20'1'='1 HTTP/1.1" 200 1842 "-" "sqlmap/1.7"
91.134.188.21 - - [24/Dec/2026:09:05:18 +0530] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 500 512 "-" "sqlmap/1.7"
```

### 5. [HIGH] Path Traversal Attempt (`WEB-002`)

- **MITRE ATT&CK:** `T1083` (Discovery)
- **Source IP:** `194.26.135.77`
- **Event Count:** 2
- **Timeframe:** `24/Dec/2026:09:10:03 +0530` → `24/Dec/2026:09:10:07 +0530`
- **Summary:** Matched 2 malicious request(s) via User-Agent: curl/8.4.0
- **Recommended Remediation:** Sanitize file path inputs, restrict web server file permissions, and block the offending IP.

**Sample Log Evidence:**
```text
194.26.135.77 - - [24/Dec/2026:09:10:03 +0530] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 162 "-" "curl/8.4.0"
194.26.135.77 - - [24/Dec/2026:09:10:07 +0530] "GET /static/%2e%2e/%2e%2e/etc/shadow HTTP/1.1" 403 162 "-" "curl/8.4.0"
```

### 6. [MEDIUM] Directory Brute-Force / Web Scanning (`WEB-003`)

- **MITRE ATT&CK:** `T1595.003` (Reconnaissance)
- **Source IP:** `203.0.113.55`
- **Event Count:** 6
- **Timeframe:** `24/Dec/2026:09:15:01 +0530` → `24/Dec/2026:09:15:06 +0530`
- **Summary:** 6 HTTP 404 responses detected (User-Agent: Gobuster/3.6)
- **Recommended Remediation:** Rate-limit or block scanner IP and ensure sensitive files (.env, backups, admin panels) are not exposed.

**Sample Log Evidence:**
```text
203.0.113.55 - - [24/Dec/2026:09:15:01 +0530] "GET /.env HTTP/1.1" 404 153 "-" "Gobuster/3.6"
203.0.113.55 - - [24/Dec/2026:09:15:02 +0530] "GET /wp-admin HTTP/1.1" 404 153 "-" "Gobuster/3.6"
203.0.113.55 - - [24/Dec/2026:09:15:03 +0530] "GET /phpmyadmin HTTP/1.1" 404 153 "-" "Gobuster/3.6"
```
