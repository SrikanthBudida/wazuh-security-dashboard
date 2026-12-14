"""Generate realistic *dummy* Wazuh alerts in alerts.json (JSON lines) format.

All hostnames, IPs and users are fictional. Run:
    python sample_data/generate_alerts.py --count 1500 -o sample_data/alerts.json
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone

AGENTS = [(f"{i:03d}", f"DEMO-{'MB' if i % 5 == 0 else 'LT'}-{100 + i:04d}", f"10.20.{i // 50}.{10 + i}") for i in range(1, 25)]

VULNS = [
    ("CVE-2024-3094", "Critical", "xz-utils", "5.6.0"),
    ("CVE-2024-6387", "High", "openssh-server", "9.6p1"),
    ("CVE-2023-4863", "High", "libwebp", "1.3.1"),
    ("CVE-2023-44487", "High", "nghttp2", "1.55.0"),
    ("CVE-2023-38545", "Critical", "curl", "8.3.0"),
    ("CVE-2024-21412", "High", "Windows SmartScreen", "10.0.22631"),
    ("CVE-2023-36884", "High", "Microsoft Office", "16.0.16626"),
    ("CVE-2024-30088", "High", "Windows Kernel", "10.0.22631"),
    ("CVE-2023-5217", "Medium", "libvpx", "1.13.0"),
    ("CVE-2024-2961", "Medium", "glibc", "2.39"),
]

RULES = [
    # (rule_id, level, description, groups, weight, kind)
    ("60122", 5, "Logon failure - Unknown user or bad password", ["windows", "authentication_failed"], 30, "user"),
    ("60204", 10, "Multiple Windows logon failures", ["windows", "authentication_failures"], 6, "user"),
    ("5710", 5, "sshd: Attempt to login using a non-existent user", ["syslog", "sshd", "invalid_login"], 14, "ip"),
    ("5712", 10, "sshd: brute force trying to get access to the system", ["syslog", "sshd", "authentication_failures"], 4, "ip"),
    ("550", 7, "Integrity checksum changed", ["ossec", "syscheck"], 10, "file"),
    ("554", 5, "File added to the system", ["ossec", "syscheck"], 6, "file"),
    ("23505", 10, "High severity vulnerability detected", ["vulnerability-detector"], 12, "vuln"),
    ("23506", 13, "Critical severity vulnerability detected", ["vulnerability-detector"], 3, "vuln"),
    ("92213", 12, "Executable dropped in folder commonly used by malware", ["sysmon", "attack"], 2, "file"),
    ("61138", 5, "New Windows service created", ["windows", "policy_changed"], 5, "file"),
    ("19007", 7, "CIS benchmark: Ensure 'Windows Firewall: Domain: Firewall state' is 'On'", ["sca"], 5, "file"),
    ("87105", 15, "Ransomware behaviour: mass file encryption detected", ["sysmon", "ransomware"], 0.3, "file"),
]

FILES = ["C:\\Windows\\System32\\drivers\\etc\\hosts", "C:\\Users\\Public\\update.exe", "/etc/ssh/sshd_config", "/etc/passwd", "C:\\ProgramData\\Temp\\svc.ps1"]
USERS = ["demo.user1", "demo.user2", "administrator", "svc_backup", "guest"]
IPS = ["203.0.113.14", "198.51.100.23", "192.0.2.77", "203.0.113.200"]


def build_alert(rng: random.Random, ts: datetime, seq: int, rule: tuple, agent: tuple) -> dict:
    rule_id, level, desc, groups, _, kind = rule
    alert: dict = {
        "id": f"{int(ts.timestamp())}.{seq}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.000+0000"),
        "rule": {"id": rule_id, "level": level, "description": desc, "groups": groups},
        "agent": {"id": agent[0], "name": agent[1], "ip": agent[2]},
        "manager": {"name": "wazuh-manager-demo"},
        "location": "EventChannel" if agent[1].startswith("DEMO-LT") else "/var/log/auth.log",
        "data": {},
    }
    if kind == "user":
        alert["data"]["dstuser"] = rng.choice(USERS)
    elif kind == "ip":
        alert["data"]["srcip"] = rng.choice(IPS)
    elif kind == "file":
        alert["syscheck"] = {"path": rng.choice(FILES), "event": "modified"}
    elif kind == "vuln":
        pool = [v for v in VULNS if (v[1] == "Critical") == (level >= 13)]
        cve, sev, pkg, ver = rng.choice(pool)
        alert["data"]["vulnerability"] = {"cve": cve, "severity": sev, "package": {"name": pkg, "version": ver}, "status": "Active"}
    return alert


def generate(count: int, seed: int = 42, hours: int = 48) -> list[dict]:
    rng = random.Random(seed)
    start = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0) - timedelta(hours=hours)
    weights = [r[4] for r in RULES]
    # A few "noisy" agents produce most alerts — as in real fleets.
    agent_weights = [6 if i in (2, 7, 13) else 1 for i in range(len(AGENTS))]
    out = []
    for seq in range(count):
        ts = start + timedelta(seconds=rng.randint(0, hours * 3600))
        rule = rng.choices(RULES, weights)[0]
        agent = rng.choices(AGENTS, agent_weights)[0]
        out.append(build_alert(rng, ts, seq, rule, agent))
    out.sort(key=lambda a: a["timestamp"])
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--count", type=int, default=1500)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("-o", "--output", default="sample_data/alerts.json")
    a = p.parse_args()
    alerts = generate(a.count, a.seed)
    with open(a.output, "w", encoding="utf-8") as fh:
        for al in alerts:
            fh.write(json.dumps(al) + "\n")
    print(f"wrote {len(alerts)} demo alerts to {a.output}")


if __name__ == "__main__":
    main()
