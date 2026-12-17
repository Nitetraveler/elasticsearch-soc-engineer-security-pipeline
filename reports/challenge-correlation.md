# SOC Challenge - Security Correlation

Author: Tariq Hussain

The ES|QL investigation pivots from the observed
authentication source IP to the affected victim host.

Authentication and process-category events are correlated
through the target host identity.

This demonstrates an investigative pivot relevant to
lateral-movement analysis, but does not establish that
lateral movement actually occurred.

Audit records do not contain a verified remote source IP.
No remote IP was artificially assigned to those records.

The threshold rule detects at least five failed
authentication events grouped by source.ip.

The threshold alert is validated independently of the
EQL sequence and KQL sudoers-directory detection.
