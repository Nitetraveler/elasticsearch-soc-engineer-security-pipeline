# SOC Incident Investigation

Author: Tariq Hussain

## Investigation classification

Controlled laboratory security simulation.

## Authentication findings

- Source IP: 172.18.0.1
- Target host: victim
- Target account: lowpriv
- Authentication failures: 6
- Authentication successes: 1
- Preceding failures within ten minutes: 6
- Sequence duration: 144.642 seconds
- First qualifying failure: 2026-12-17T06:47:11.893Z
- Successful authentication: 2026-12-17T06:49:36.535Z

## Investigation methods

- Elasticsearch Query DSL aggregations
- ES|QL statistical investigation
- Successful authentication pivot
- Chronological event reconstruction
- Auditd privileged-activity investigation

## Analyst assessment

The observed authentication pattern is consistent with
the controlled brute-force detection scenario.

Genuine sudoers-directory audit events were also observed
on the laboratory victim.

Temporal and host correlation alone do not establish
that the same user performed both activities.

## Acceptance

All Task 5 investigation checks passed.
