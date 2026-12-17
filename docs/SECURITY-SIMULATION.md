# Controlled SOC Security Simulation

Author: Tariq Hussain

All authentication testing was restricted to the
isolated laboratory victim on localhost.

Six intentionally rejected authentications followed
by a known-credential login reproduce the detection
pattern without password discovery.

Restricted sudo execution and an empty audit marker
produce genuine privileged-activity telemetry.

No additional privileges were granted.
No sensitive password files were accessed.

These are intentional laboratory security events.

SOC-006 documents the unexpected SSH exit-code
handling defect and its correction.
