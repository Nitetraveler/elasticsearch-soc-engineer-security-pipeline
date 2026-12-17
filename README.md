# Containerised Elastic SOC Security Pipeline

**Author: Tariq Hussain**

![Validation](https://img.shields.io/badge/Validation-22%2F22-brightgreen)
![Elastic Stack](https://img.shields.io/badge/Elastic_Stack-8.14.3-blue)
![Detection Rules](https://img.shields.io/badge/Detection_Rules-3%2F3-brightgreen)
![Verified Alerts](https://img.shields.io/badge/Verified_Alerts-9-orange)
![Portfolio](https://img.shields.io/badge/Portfolio-30_Graphics-blue)

![Project Overview](portfolio/01-project-overview.png)

## Executive Summary

An API-driven Security Operations Centre laboratory using
Elasticsearch, Kibana, Filebeat, Logstash, OpenSSH and auditd.

Completed on 17 December 2026.

## Technical Acceptance

| Metric | Verified Result |
|---|---|
| Main Tasks | 8/8 adapted PASS |
| Challenge Extension | PASS |
| Final Validation | 22/22 |
| Failed Checks | 0 |
| Operational Containers | 5 |
| Automated Detection Rules | 3 |
| Verified Alert Snapshot | 9 |
| Critical Parsing Errors | 0 |
| Parser Regression Tests | 4/4 |
| Repaired Documents | 2 |
| Lost Kernel Audit Events | 0 |
| Portfolio Graphics | 30 |

## Architecture

![Architecture](portfolio/02-architecture.png)

Victim -> Filebeat -> Logstash -> Elasticsearch -> Kibana

The pipeline collects genuine Linux authentication and
kernel audit telemetry, normalises security events,
supports threat hunting and generates automated alerts.

## Detection Engineering Results

| Rule | Type | Severity | Alerts |
|---|---|---|---:|
| SSH brute-force followed by success | EQL | High | 5 |
| Sudoers directory activity | KQL | Medium | 3 |
| Repeated authentication failures | Threshold | Medium | 1 |

All three rule executions succeeded.

## Incident Investigation

- Six failed SSH authentications.
- One successful authentication.
- Sequence duration: 144.642 seconds.
- Same-source and same-user correlation verified.
- Three sudoers audit matches.
- Query DSL, ES|QL and EQL investigations passed.

## Technologies

- Ubuntu 24.04.5 LTS
- Docker Engine 29.9.0
- Docker Compose 5.6.0
- Elasticsearch 8.14.3
- Kibana 8.14.3
- Logstash 8.14.3
- Filebeat 8.14.3
- Python, Bash, JSON, Linux Audit

## Engineering Adaptations

The original laboratory was adapted for a constrained
Ubuntu instance with 3.7 GiB RAM and 4 GiB temporary swap.

Controlled authentication rejections replaced password
discovery. Restricted sudo activity replaced additional
privilege grants. No sensitive password files were accessed.

Host auditd was preserved using scoped laboratory watches
and manually invoked incremental audit export.

All published API and SSH ports were restricted to localhost.

Host correlation does not establish actual lateral movement.

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for SOC-001
through SOC-010, including symptoms, root causes,
corrective actions and verification.

The Docker Kibana health-check refinement remains pending.
Authenticated overall API status was used for acceptance.

## Repository Contents

| Directory | Purpose |
|---|---|
| victim/ | Isolated Linux victim configuration |
| filebeat/ | Security log collection |
| logstash/ | ECS parsing and index mapping |
| queries/ | Security investigation queries |
| rules/ | Automated detection definitions |
| tests/ | Live laboratory validator |
| evidence/ | Curated acceptance evidence |
| reports/ | Investigation reports |
| docs/ | Technical documentation |
| tools/ | Supporting utilities |
| portfolio/ | Thirty verified PNG graphics |

## Verification

Run:

    ./verify-public.sh

This verifies the published artifact checksums and
recorded acceptance results.

The original live validator requires the deployed runtime,
private credentials and original historical manifests.

This repository is a curated technical portfolio, not
a complete one-command production deployment.

Private credentials and raw security logs are excluded.

## Portfolio

[View all 30 portfolio graphics](portfolio/README.md)

![Final Acceptance](portfolio/30-final-acceptance.png)

---

**Author: Tariq Hussain**
