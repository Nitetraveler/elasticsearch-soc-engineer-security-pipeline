#!/usr/bin/env python3

import os
import sys
import json
import base64
import re
import subprocess
from pathlib import Path
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.parse import urlencode

ES = "http://127.0.0.1:9200"
KB = "http://127.0.0.1:5601"

AUTH = base64.b64encode(
    ("elastic:" + os.environ["ELASTIC_PASSWORD"]).encode()
).decode()

CONTAINERS = [
    "es01", "kib01", "victim", "logstash", "filebeat"
]

BF = "lab-ssh-bruteforce-eql"
PE = "lab-sudoers-change"
TH = "lab-ssh-failure-threshold"

RESULTS = []


def api(base, path, body=None):
    headers = {
        "Authorization": "Basic " + AUTH,
        "Content-Type": "application/json",
        "kbn-xsrf": "true"
    }

    data = None if body is None else json.dumps(body).encode()

    request = Request(
        base + path,
        data=data,
        headers=headers
    )

    with urlopen(request, timeout=90) as response:
        return json.load(response)


def command(*args):
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=60
    )


def check(name, function):
    try:
        passed = bool(function())
        detail = "" if passed else "Condition not satisfied"
    except Exception as exc:
        passed = False
        detail = str(exc)

    result = {
        "check": name,
        "status": "PASS" if passed else "FAIL",
        "detail": detail
    }

    RESULTS.append(result)

    print(
        f"{result['status']} - {name}",
        flush=True
    )

    if detail:
        print("  " + detail, flush=True)


def count(query=None):
    body = {"query": query} if query else None

    return api(
        ES, "/soc-logs-*/_count", body
    )["count"]


def term(field, value):
    return {"term": {field: value}}


def rule(rule_id):
    return api(
        KB,
        "/api/detection_engine/rules?"
        + urlencode({"rule_id": rule_id})
    )


def valid_rule(rule_id, rule_type):
    data = rule(rule_id)

    return (
        data["rule_id"] == rule_id
        and data["enabled"] is True
        and data["type"] == rule_type
        and data.get(
            "execution_summary", {}
        ).get(
            "last_execution", {}
        ).get("status") in ("succeeded", "success")
    )


def alerts(rule_id):
    return api(
        ES,
        "/.alerts-security.alerts-default/_count",
        {
            "query": term(
                "kibana.alert.rule.rule_id", rule_id
            )
        }
    )["count"]


def eql(query):
    response = api(
        ES,
        "/soc-logs-*/_eql/search",
        {"query": query}
    )

    if response.get("timed_out"):
        raise RuntimeError("EQL query timed out")

    return response["hits"]


def esql(path):
    query = Path(path).read_text()

    return api(
        ES,
        "/_query?format=json",
        {"query": query}
    )


def running_containers():
    for container in CONTAINERS:
        result = command(
            "docker", "inspect",
            "--format",
            "{{.State.Running}} {{.State.OOMKilled}}",
            container
        )

        if (
            result.returncode != 0
            or result.stdout.strip() != "true false"
        ):
            return False

    return True


def valid_threshold():
    data = rule(TH)

    return (
        valid_rule(TH, "threshold")
        and data["threshold"]["field"] == ["source.ip"]
        and data["threshold"]["value"] == 5
    )


def valid_correlation():
    data = esql(
        "queries/challenge-host-correlation.esql"
    )

    columns = [c["name"] for c in data["columns"]]

    category = columns.index("event.category")
    events = columns.index("events")

    found = {
        row[category]
        for row in data["values"]
        if row[events] > 0
    }

    return {"authentication", "process"} <= found


def evidence_integrity():
    manifests = [
        f"evidence/task{i}-artifacts.sha256"
        for i in range(1, 9)
    ]

    manifests.append(
        "evidence/challenge-artifacts.sha256"
    )

    return all(
        command(
            "sha256sum", "-c", "--quiet", manifest
        ).returncode == 0
        for manifest in manifests
    )


def provider_services():
    services = [
        "dcvserver",
        "docker",
        "containerd",
        "health-monitor",
        "auditd"
    ]

    active = all(
        command(
            "systemctl", "is-active", "--quiet", service
        ).returncode == 0
        for service in services
    )

    ssh = any(
        command(
            "systemctl", "is-active", "--quiet", service
        ).returncode == 0
        for service in ["ssh.service", "ssh.socket"]
    )

    listeners = all(
        "LISTEN" in command(
            "ss", "-H", "-lnt", f"sport = :{port}"
        ).stdout
        for port in [22, 8443]
    )

    return active and ssh and listeners


def audit_health():
    data = command(
        "sudo", "-n", "auditctl", "-s"
    )

    return (
        data.returncode == 0
        and re.search(r"^enabled\s+1\s*$", data.stdout, re.M)
        and re.search(r"^lost\s+0\s*$", data.stdout, re.M)
    )


def port_isolation():
    expected = [
        ("es01", "9200/tcp", "127.0.0.1:9200"),
        ("kib01", "5601/tcp", "127.0.0.1:5601"),
        ("victim", "22/tcp", "127.0.0.1:2222")
    ]

    for container, port, address in expected:
        result = command(
            "docker", "port", container, port
        )

        if (
            result.returncode != 0
            or result.stdout.strip() != address
        ):
            return False

    return True


def parser_regression():
    data = json.loads(
        Path(
            "evidence/task3-parser-regression.json"
        ).read_text()
    )

    return (
        len(data) == 4
        and all(x["result"] == "PASS" for x in data)
    )


print("========== ORIGINAL LAB VALIDATION ==========")

check(
    "01 - Elasticsearch 8.14.3 reachable",
    lambda: api(ES, "/")["version"]["number"] == "8.14.3"
)

check(
    "02 - Kibana available",
    lambda: api(KB, "/api/status")[
        "status"
    ]["overall"]["level"] == "available"
)

check(
    "03 - All five laboratory containers running",
    running_containers
)

check(
    "04 - SOC documents present",
    lambda: count() > 0
)

check(
    "05 - Failed authentications indexed",
    lambda: count(term("event.outcome", "failure")) > 0
)

check(
    "06 - Auditd process events indexed",
    lambda: count(term("event.module", "auditd")) > 0
)

check(
    "07 - Original EQL validation sequence matches",
    lambda: len(eql(
        'sequence by source.ip with maxspan=10m '
        '[ authentication where event.outcome == "failure" ] '
        '[ authentication where event.outcome == "success" ]'
    ).get("sequences", [])) >= 1
)

check(
    "08 - SSH EQL rule operational",
    lambda: valid_rule(BF, "eql")
)

check(
    "09 - SSH EQL alerts generated",
    lambda: alerts(BF) >= 1
)

check(
    "10 - Sudoers KQL rule operational",
    lambda: valid_rule(PE, "query")
)

check(
    "11 - Sudoers KQL alerts generated",
    lambda: alerts(PE) >= 1
)

print("========== EXTENDED LAB VALIDATION ==========")

check(
    "12 - Challenge threshold rule operational",
    valid_threshold
)

check(
    "13 - Independent threshold alerts generated",
    lambda: alerts(TH) >= 1
)

check(
    "14 - ES|QL host correlation verified",
    valid_correlation
)

check(
    "15 - Enhanced same-user EQL sequence matches",
    lambda: len(eql(
        Path("queries/task6-ssh-enhanced.eql").read_text()
    ).get("sequences", [])) >= 1
)

check(
    "16 - Privileged activity EQL matches",
    lambda: len(eql(
        Path("queries/task6-privesc.eql").read_text()
    ).get("events", [])) >= 1
)

check(
    "17 - Zero critical parsing errors",
    lambda: count({
        "terms": {
            "tags": [
                "_grok_auth_failure",
                "_grok_audit_failure",
                "_grok_audit_key_failure",
                "_dateparsefailure"
            ]
        }
    }) == 0
)

check(
    "18 - All task and challenge evidence checksums valid",
    evidence_integrity
)

check(
    "19 - Provider services and listeners preserved",
    provider_services
)

check(
    "20 - Host audit enabled with zero lost events",
    audit_health
)

check(
    "21 - Laboratory API and SSH ports isolated",
    port_isolation
)

check(
    "22 - All four parser regression tests passed",
    parser_regression
)

passed = sum(
    x["status"] == "PASS" for x in RESULTS
)

failed = len(RESULTS) - passed

summary = {
    "author": "Tariq Hussain",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "total_checks": len(RESULTS),
    "passed": passed,
    "failed": failed,
    "acceptance": "PASS" if failed == 0 else "FAIL",
    "results": RESULTS
}

Path("evidence/final-validation.json").write_text(
    json.dumps(summary, indent=2) + "\n"
)

print("==============================================")
print(f"TOTAL CHECKS: {len(RESULTS)}")
print(f"PASS={passed} FAIL={failed}")
print(
    "ALL CHECKS PASSED"
    if failed == 0
    else "VALIDATION FAILED"
)
print("==============================================")

sys.exit(0 if failed == 0 else 1)
