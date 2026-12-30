import re
from collections import defaultdict

# Stateless signature rules organized by the 5 SOC categories
STATELESS_RULES = [
    # 1. Authentication & Access Anomalies
    {
        "category": "Authentication & Access",
        "name": "Privilege Escalation (Sudo / Admin Group)",
        "severity": "HIGH",
        "mitre": "T1068 / T1078",
        "pattern": re.compile(
            r"(sudo:|usermod\s+-aG\s+(sudo|wheel|root)|EventCode[=:\s]+(4672|4728|4732)|added to .*administrators)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "Authentication & Access",
        "name": "Account Creation / Deletion",
        "severity": "HIGH",
        "mitre": "T1136 / T1531",
        "pattern": re.compile(
            r"(useradd|adduser|userdel|net\s+user\s+.*(/add|/delete)|EventCode[=:\s]+(4720|4726))",
            re.IGNORECASE,
        ),
    },
    # 2. Network & Traffic Indicators
    {
        "category": "Network & Traffic",
        "name": "Unusual Outbound Data Transfer",
        "severity": "HIGH",
        "mitre": "T1041",
        "pattern": re.compile(
            r"(bytes[=:\s]+(\d{7,})|outbound.*(\d{3,}\s?MB|\d+\s?GB)|exfil|large transfer)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "Network & Traffic",
        "name": "Firewall Blocked / Dropped Spike",
        "severity": "LOW",
        "mitre": "T1046",
        "pattern": re.compile(
            r"(DENY|DROP|BLOCKED|UFW BLOCK|iptables.*DROP|REJECT)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "Network & Traffic",
        "name": "DNS Anomaly (Suspicious TLD / Tunneling)",
        "severity": "MEDIUM",
        "mitre": "T1071.004",
        "pattern": re.compile(
            r"([a-zA-Z0-9\-]{30,}\.[a-z]{2,}|query.*\.(xyz|top|tk|ml|ga|onion|ru|cn)\b)",
            re.IGNORECASE,
        ),
    },
    # 3. System & Process Behavior
    {
        "category": "System & Process",
        "name": "Unauthorized Execution / LOLBin / Unusual Dir",
        "severity": "HIGH",
        "mitre": "T1059 / T1218",
        "pattern": re.compile(
            r"(/tmp/|/dev/shm/|AppData\\Local\\Temp|powershell.*(-enc|-e\s|encodedcommand|downloadstring)|certutil\s+-urlcache|rundll32|regsvr32|bash\s+-i|python\s+-c)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "System & Process",
        "name": "Critical Security Service Stopped",
        "severity": "CRITICAL",
        "mitre": "T1562.001",
        "pattern": re.compile(
            r"(stop.*(defender|windefend|auditd|rsyslog|wazuh|splunk|firewall|ufw|edr)|systemctl\s+(stop|disable)|EventCode[=:\s]+(7036|7040).*stopped)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "System & Process",
        "name": "System Crash / Unexpected Reboot",
        "severity": "MEDIUM",
        "mitre": "T1529",
        "pattern": re.compile(
            r"(kernel panic|unexpected shutdown|EventCode[=:\s]+(41|1074|6008)|segfault|oom-killer|system reboot)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "System & Process",
        "name": "Scheduled Task / Cron Persistence",
        "severity": "HIGH",
        "mitre": "T1053",
        "pattern": re.compile(
            r"(crontab|schtasks\s+/create|/etc/cron\.|EventCode[=:\s]+(4698|4702))",
            re.IGNORECASE,
        ),
    },
    # 4. Application & Web Server Events
    {
        "category": "Application & Web",
        "name": "Web Injection Attempt (SQLi / XSS / CMDi)",
        "severity": "HIGH",
        "mitre": "T1190",
        "pattern": re.compile(
            r"(union\s+select|'?\s*or\s+1=1|;\s*drop\s+table|<script>|javascript:|onerror=|onload=|\|\s*(cat|ls|whoami|id))",
            re.IGNORECASE,
        ),
    },
    {
        "category": "Application & Web",
        "name": "Directory Traversal Attempt",
        "severity": "HIGH",
        "mitre": "T1083",
        "pattern": re.compile(
            r"(\.\./|\.\.\\|%2e%2e%2f|/etc/passwd|/etc/shadow|win\.ini)",
            re.IGNORECASE,
        ),
    },
    # 5. Log Integrity & Tampering
    {
        "category": "Log Integrity",
        "name": "Audit Log Cleared / Tampering",
        "severity": "CRITICAL",
        "mitre": "T1070.001",
        "pattern": re.compile(
            r"(EventCode[=:\s]+(1102|104)|history\s+-c|rm\s+-rf\s+/var/log|truncate\s+-s\s*0\s+/var/log|wevtutil\s+cl)",
            re.IGNORECASE,
        ),
    },
    {
        "category": "Log Integrity",
        "name": "Time Desynchronization Detected",
        "severity": "MEDIUM",
        "mitre": "T1070.006",
        "pattern": re.compile(
            r"(time.*skew|clock.*desync|ntp.*error|EventCode[=:\s]+4616|system time was changed)",
            re.IGNORECASE,
        ),
    },
]

IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAILED_AUTH_REGEX = re.compile(r"(Failed password|EventCode[=:\s]+4625|authentication failure)", re.IGNORECASE)
SUCCESS_AUTH_REGEX = re.compile(r"(Accepted password|EventCode[=:\s]+4624|session opened)", re.IGNORECASE)
TIME_REGEX = re.compile(r"\b(\d{2}):(\d{2}):(\d{2})\b")
PORT_REGEX = re.compile(r"(?:port|dpt|dport)[=:\s]+(\d{1,5})", re.IGNORECASE)
HTTP_STATUS_REGEX = re.compile(r"\s(401|403|404|500)\s")
GEO_REGEX = re.compile(r"geo[=:\s]+([A-Z]{2}|[A-Za-z]+)", re.IGNORECASE)


def parse_seconds(line):
    m = TIME_REGEX.search(line)
    if not m:
        return None
    h, mn, s = map(int, m.groups())
    return h * 3600 + mn * 60 + s


def analyze_logs(lines, brute_force_threshold=5):
    alerts = []
    failed_counts = defaultdict(int)
    bf_flagged = set()
    compromised_ips = set()
    ports_by_ip = defaultdict(set)
    port_scan_flagged = set()
    conn_times_by_ip = defaultdict(list)
    beacon_flagged = set()
    http_errors = defaultdict(int)
    http_flagged = set()
    geo_by_ip = defaultdict(set)
    geo_flagged = set()
    last_timestamp = None
    last_line_num = 0

    for line_num, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue

        ip_match = IP_REGEX.search(line)
        src_ip = ip_match.group(0) if ip_match else "N/A"
        ts_sec = parse_seconds(line)

        # 5. Logging Gap Detection (> 30 mins between consecutive timestamped entries)
        if ts_sec is not None and last_timestamp is not None:
            gap = ts_sec - last_timestamp
            if gap >= 1800:
                alerts.append({
                    "line": line_num,
                    "category": "Log Integrity",
                    "severity": "MEDIUM",
                    "rule": f"Logging Gap Detected ({gap // 60} min silence since line {last_line_num})",
                    "mitre": "T1562.002",
                    "src_ip": src_ip,
                    "raw": line,
                })
        if ts_sec is not None:
            last_timestamp = ts_sec
            last_line_num = line_num

        # 1. Off-Hours Activity (00:00 - 05:59 or 22:00 - 23:59)
        if ts_sec is not None:
            hour = ts_sec // 3600
            if (hour < 6 or hour >= 22) and SUCCESS_AUTH_REGEX.search(line):
                alerts.append({
                    "line": line_num,
                    "category": "Authentication & Access",
                    "severity": "MEDIUM",
                    "rule": f"Off-Hours Privileged/Login Activity ({hour:02d}:00)",
                    "mitre": "T1078",
                    "src_ip": src_ip,
                    "raw": line,
                })

        # 1. Impossible Travel (Two different geo locations for same IP)
        geo_match = GEO_REGEX.search(line)
        if geo_match and src_ip != "N/A":
            loc = geo_match.group(1).upper()
            geo_by_ip[src_ip].add(loc)
            if len(geo_by_ip[src_ip]) >= 2 and src_ip not in geo_flagged:
                geo_flagged.add(src_ip)
                alerts.append({
                    "line": line_num,
                    "category": "Authentication & Access",
                    "severity": "CRITICAL",
                    "rule": f"Impossible Travel ({', '.join(geo_by_ip[src_ip])})",
                    "mitre": "T1078",
                    "src_ip": src_ip,
                    "raw": line,
                })

        # 1. Brute-Force -> Successful Login
        if FAILED_AUTH_REGEX.search(line) and src_ip != "N/A":
            failed_counts[src_ip] += 1
            if failed_counts[src_ip] >= brute_force_threshold and src_ip not in bf_flagged:
                bf_flagged.add(src_ip)
                alerts.append({
                    "line": line_num,
                    "category": "Authentication & Access",
                    "severity": "HIGH",
                    "rule": f"Brute-Force Attack ({brute_force_threshold}+ Failed Logins)",
                    "mitre": "T1110.001",
                    "src_ip": src_ip,
                    "raw": line,
                })

        if SUCCESS_AUTH_REGEX.search(line) and src_ip != "N/A":
            if failed_counts[src_ip] >= brute_force_threshold and src_ip not in compromised_ips:
                compromised_ips.add(src_ip)
                alerts.append({
                    "line": line_num,
                    "category": "Authentication & Access",
                    "severity": "CRITICAL",
                    "rule": "Brute Force Followed by Successful Login!",
                    "mitre": "T1078",
                    "src_ip": src_ip,
                    "raw": line,
                })

        # 2. Port Scanning (5+ unique ports from same IP)
        port_match = PORT_REGEX.search(line)
        if port_match and src_ip != "N/A":
            ports_by_ip[src_ip].add(port_match.group(1))
            if len(ports_by_ip[src_ip]) >= 5 and src_ip not in port_scan_flagged:
                port_scan_flagged.add(src_ip)
                alerts.append({
                    "line": line_num,
                    "category": "Network & Traffic",
                    "severity": "HIGH",
                    "rule": f"Port Scan Detected ({len(ports_by_ip[src_ip])} unique ports)",
                    "mitre": "T1046",
                    "src_ip": src_ip,
                    "raw": line,
                })

        # 2. Beaconing (periodic outbound intervals)
        if src_ip != "N/A" and ts_sec is not None and re.search(r"(beacon|outbound|GET|POST|SYN)", line, re.IGNORECASE):
            conn_times_by_ip[src_ip].append(ts_sec)
            times = conn_times_by_ip[src_ip]
            if len(times) >= 4 and src_ip not in beacon_flagged:
                intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
                if all(i > 0 for i in intervals) and (max(intervals) - min(intervals) <= 2):
                    beacon_flagged.add(src_ip)
                    alerts.append({
                        "line": line_num,
                        "category": "Network & Traffic",
                        "severity": "CRITICAL",
                        "rule": f"Possible C2 Beaconing (every ~{intervals[0]}s)",
                        "mitre": "T1071",
                        "src_ip": src_ip,
                        "raw": line,
                    })

        # 4. HTTP Status Spikes (401/403/404/500)
        http_match = HTTP_STATUS_REGEX.search(line)
        if http_match:
            code = http_match.group(1)
            http_errors[code] += 1
            if http_errors[code] >= 3 and code not in http_flagged:
                http_flagged.add(code)
                alerts.append({
                    "line": line_num,
                    "category": "Application & Web",
                    "severity": "MEDIUM",
                    "rule": f"HTTP {code} Status Spike Detected ({http_errors[code]}+ hits)",
                    "mitre": "T1595.003",
                    "src_ip": src_ip,
                    "raw": line,
                })

        # Stateless rules across all 5 categories
        for rule in STATELESS_RULES:
            if rule["pattern"].search(line):
                alerts.append({
                    "line": line_num,
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "rule": rule["name"],
                    "mitre": rule["mitre"],
                    "src_ip": src_ip,
                    "raw": line,
                })

    return alerts