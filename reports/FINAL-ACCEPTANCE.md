# Final Laboratory Acceptance

Author: Tariq Hussain

Passed: 22
Failed: 0

| Check | Result |
|---|---|
| 01 - Elasticsearch 8.14.3 reachable | PASS |
| 02 - Kibana available | PASS |
| 03 - All five laboratory containers running | PASS |
| 04 - SOC documents present | PASS |
| 05 - Failed authentications indexed | PASS |
| 06 - Auditd process events indexed | PASS |
| 07 - Original EQL validation sequence matches | PASS |
| 08 - SSH EQL rule operational | PASS |
| 09 - SSH EQL alerts generated | PASS |
| 10 - Sudoers KQL rule operational | PASS |
| 11 - Sudoers KQL alerts generated | PASS |
| 12 - Challenge threshold rule operational | PASS |
| 13 - Independent threshold alerts generated | PASS |
| 14 - ES|QL host correlation verified | PASS |
| 15 - Enhanced same-user EQL sequence matches | PASS |
| 16 - Privileged activity EQL matches | PASS |
| 17 - Zero critical parsing errors | PASS |
| 18 - All task and challenge evidence checksums valid | PASS |
| 19 - Provider services and listeners preserved | PASS |
| 20 - Host audit enabled with zero lost events | PASS |
| 21 - Laboratory API and SSH ports isolated | PASS |
| 22 - All four parser regression tests passed | PASS |

## Detection Results

| Rule | Execution | Alerts |
|---|---|---:|
| lab-ssh-bruteforce-eql | succeeded | 5 |
| lab-sudoers-change | succeeded | 3 |
| lab-ssh-failure-threshold | succeeded | 1 |
