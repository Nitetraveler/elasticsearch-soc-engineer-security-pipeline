#!/usr/bin/env python3

import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "portfolio"
OUT.mkdir(exist_ok=True)

def load(name):
    return json.loads(
        (ROOT / "evidence" / name).read_text()
    )

final = load("final-validation.json")
parser = load("task3-final-acceptance.json")
incident = load("task5-summary.json")
eql = load("task6-summary.json")
simulation = load("task4-summary.json")
alerts = load("detection-alert-summary.json")
cluster = load("task1-cluster-health.json")

counts = {
    item["rule_id"]: item["alert_count"]
    for item in alerts
}

bf = counts["lab-ssh-bruteforce-eql"]
pe = counts["lab-sudoers-change"]
th = counts["lab-ssh-failure-threshold"]
total = sum(counts.values())

assert final["passed"] == 22
assert final["failed"] == 0
assert len(counts) == 3
assert min(counts.values()) >= 1

specs = [
    ("project-overview", "Elastic SOC Engineering",
     "22/22", ["Eight main tasks and challenge accepted",
     "Five operational containers",
     "Three automated detection rules"],
     "final-validation.json"),

    ("architecture", "Containerised SOC Architecture",
     "5 services", ["Victim -> Filebeat -> Logstash",
     "Logstash -> Elasticsearch",
     "Kibana Detection Engine -> Alerts"],
     "final-validation.json"),

    ("environment", "Resource-Constrained Deployment",
     "3.7 GiB RAM", ["Ubuntu 24.04.5 LTS",
     "Two virtual CPUs",
     "4 GiB temporary swap"],
     "Verified environment terminal output"),

    ("elasticsearch", "Elasticsearch Deployment",
     "8.14.3", ["Single-node cluster",
     "Authenticated REST API",
     "Localhost port 9200"],
     "final-validation.json"),

    ("cluster-health", "Elasticsearch Cluster Health",
     cluster["status"].upper(),
     [f'{cluster["active_shards"]} active shards at Task 1',
     f'{cluster["unassigned_shards"]} unassigned shards',
     "Single-node topology"],
     "task1-cluster-health.json"),

    ("kibana", "Kibana API Availability",
     "AVAILABLE", ["All services and plugins available",
     "Authenticated status verification",
     "API-only laboratory workflow"],
     "task1-kibana-status.json"),

    ("basic-license", "Elastic Basic Licence",
     "ACTIVE", ["Basic licence verified",
     "Security authentication enabled",
     "Detection Engine operational"],
     "task1-license.json"),

    ("victim-isolation", "Victim Container Isolation",
     "LOCALHOST", ["Dedicated Ubuntu victim",
     "SSH bound to port 2222",
     "Non-privileged container"],
     "task2-telemetry-summary.txt"),

    ("auth-telemetry", "Linux Authentication Telemetry",
     "15 records", ["Initial genuine SSH logs captured",
     "Successful analyst authentication",
     "Dedicated authentication log"],
     "task2-telemetry-summary.txt"),

    ("audit-telemetry", "Linux Kernel Audit Telemetry",
     "20 records", ["Initial genuine audit records",
     "Scoped filesystem watches",
     "Host audit daemon preserved"],
     "task2-telemetry-summary.txt"),

    ("filebeat", "Filebeat Log Collection",
     "PASS", ["System authentication module",
     "Auditd log module",
     "Persistent Filebeat registry"],
     "task3-final-acceptance.json"),

    ("logstash", "Logstash Normalisation",
     "PASS", ["Custom ECS-style parsing",
     "Explicit index field mappings",
     "Constrained JVM configuration"],
     "task3-final-acceptance.json"),

    ("indexing", "SOC Document Indexing",
     str(parser["documents"]),
     ["Task 3 verified document snapshot",
     "Authentication and process events",
     "Index pattern: soc-logs-*"],
     "task3-final-acceptance.json"),

    ("ecs-mapping", "Detection-Critical Field Mapping",
     "PASS", ["source.ip mapped as IP",
     "event.outcome mapped as keyword",
     "@timestamp mapped as date"],
     "Verified Task 3 field checks"),

    ("parser-defect", "Parser Defect Investigation",
     str(parser["repaired_documents"]) + " repaired",
     ["Valid null audit keys were misclassified",
     "Targeted document updates applied",
     "Original messages preserved"],
     "task3-final-acceptance.json"),

    ("parser-regression", "Parser Regression Testing",
     str(parser["regression_tests_passed"]) + "/4",
     ["Two null-key fixtures",
     "Two named audit-key fixtures",
     "Genuine records used for testing"],
     "task3-parser-regression.json"),

    ("parser-integrity", "Parsing Integrity",
     str(parser["critical_parsing_errors"]),
     ["Zero critical parsing errors",
     "Valid null keys handled explicitly",
     "No affected documents deleted"],
     "task3-final-acceptance.json"),

    ("authentication-simulation", "Controlled Authentication Test",
     str(simulation["authentication_failures"]) + " failures",
     ["Isolated localhost victim",
     "Known-credential success followed",
     "No password-discovery exercise"],
     "task4-summary.json"),

    ("successful-pivot", "Successful Authentication Pivot",
     str(incident["total_successes"]) + " success",
     ["Account: " + incident["user"],
     "Target: " + incident["target_host"],
     "Same laboratory source IP"],
     "task5-summary.json"),

    ("incident-timeline", "Incident Timeline Reconstruction",
     str(incident["sequence_duration_seconds"]) + "s",
     ["Six failures before successful login",
     "Chronological reconstruction verified",
     "Sequence within ten-minute window"],
     "task5-summary.json"),

    ("query-dsl", "Elasticsearch Query DSL",
     incident["query_dsl"],
     ["Failed authentication aggregation",
     "Source IP and username grouping",
     "Successful login pivot"],
     "task5-summary.json"),

    ("esql", "ES|QL Security Investigation",
     incident["esql"],
     ["Statistical event aggregation",
     "Authentication outcome distribution",
     "Privileged activity investigation"],
     "task5-summary.json"),

    ("eql-sequence", "Original EQL Sequence",
     str(eql["original_eql_matches"]) + " match",
     ["Three failures followed by success",
     "Same source IP correlation",
     "Maximum span: ten minutes"],
     "task6-summary.json"),

    ("enhanced-eql", "Enhanced EQL Correlation",
     str(eql["enhanced_eql_matches"]) + " match",
     ["Source IP and username correlation",
     "Ordered authentication behaviour",
     "Reduced unrelated-user correlation"],
     "task6-summary.json"),

    ("privileged-activity", "Privileged Activity Investigation",
     str(eql["privileged_activity_matches"]) + " matches",
     ["Process-category audit records",
     "auditd.log.key: sudoers_change",
     "No additional privileges granted"],
     "task6-summary.json"),

    ("eql-alerts", "Automated EQL Detection",
     str(bf) + " alerts",
     ["SSH failure sequence rule",
     "High severity / risk score 73",
     "Execution succeeded"],
     "detection-alert-summary.json"),

    ("kql-alerts", "Automated KQL Detection",
     str(pe) + " alerts",
     ["Sudoers-directory audit activity",
     "Medium severity / risk score 47",
     "Execution succeeded"],
     "detection-alert-summary.json"),

    ("threshold-alerts", "Threshold Detection Challenge",
     str(th) + " alert",
     ["Five or more failed authentications",
     "Grouped by source.ip",
     "Independent threshold alert verified"],
     "detection-alert-summary.json"),

    ("host-correlation", "ES|QL Host Correlation",
     "PASS", ["Authentication-to-host investigation pivot",
     "Process-category activity correlated",
     "Not proof of actual lateral movement"],
     "challenge-host-correlation.json"),

    ("final-acceptance", "Final Technical Acceptance",
     f'{final["passed"]}/{final["total_checks"]}',
     ["All eight main tasks: adapted PASS",
     f"Three rules / {total} verified alerts",
     "Challenge and evidence integrity: PASS"],
     "final-validation.json"),
]

assert len(specs) == 30

FONTROOT = Path("/usr/share/fonts/truetype/dejavu")

def font(size, bold=False):
    name = "DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf"
    return ImageFont.truetype(str(FONTROOT / name), size)

BG = "#0B1120"
PANEL = "#111D30"
WHITE = "#F1F5F9"
MUTED = "#A0AEC0"
CYAN = "#38BDF8"
GREEN = "#4ADE80"
BORDER = "#24364F"

def draw_fit(draw, position, value, size, width, color, bold=False):
    while size > 15:
        f = font(size, bold)
        if draw.textlength(value, font=f) <= width:
            break
        size -= 1

    draw.text(position, value, font=f, fill=color)

for number, (slug, title, metric, lines, source) in enumerate(specs, 1):

    image = Image.new("RGB", (1600, 900), BG)
    d = ImageDraw.Draw(image)

    d.rectangle((0, 0, 1600, 12), fill=CYAN)

    d.text(
        (70, 50), "ELASTIC SOC ENGINEERING",
        font=font(29, True), fill=CYAN
    )

    d.text(
        (70, 96), "SECURITY OPERATIONS | TECHNICAL PORTFOLIO",
        font=font(19), fill=MUTED
    )

    d.rounded_rectangle(
        (1395, 48, 1530, 104),
        radius=12, fill=PANEL, outline=BORDER
    )

    d.text(
        (1414, 62), f"{number:02d}/30",
        font=font(24, True), fill=WHITE
    )

    draw_fit(
        d, (70, 165), title, 51, 1460, WHITE, True
    )

    d.rounded_rectangle(
        (70, 255, 1530, 440),
        radius=20, fill=PANEL, outline=BORDER, width=2
    )

    d.text(
        (105, 280), "VERIFIED RESULT",
        font=font(21, True), fill=MUTED
    )

    draw_fit(
        d, (105, 320), metric, 72, 1360, GREEN, True
    )

    for i, line in enumerate(lines):
        y = 484 + i * 78

        d.rounded_rectangle(
            (70, y, 1530, y + 64),
            radius=10, fill=PANEL
        )

        d.ellipse((96, y + 22, 116, y + 42), fill=CYAN)

        draw_fit(
            d, (139, y + 15), line, 27, 1350, WHITE
        )

    d.line((70, 750, 1530, 750), fill=BORDER, width=2)

    draw_fit(
        d, (70, 773), "Evidence: " + source,
        20, 1450, MUTED
    )

    d.text(
        (70, 825), "Author: Tariq Hussain",
        font=font(24, True), fill=WHITE
    )

    d.text(
        (1155, 829), "17 DEC 2026 | LAB EVIDENCE",
        font=font(18), fill=MUTED
    )

    filename = OUT / f"{number:02d}-{slug}.png"
    image.save(filename, optimize=True)

    print(f"PASS: {filename.name} - 1600x900")

images = sorted(OUT.glob("*.png"))
assert len(images) == 30, len(images)

for path in images:
    with Image.open(path) as image:
        assert image.size == (1600, 900), path
        assert image.format == "PNG", path
        image.verify()

print("==============================================")
print("ALL 30 PORTFOLIO GRAPHICS GENERATED")
print("ALL 30 PNG FILES VERIFIED")
print("RESOLUTION: 1600 x 900")
print("AUTHOR: TARIQ HUSSAIN")
print("==============================================")
