
# Elastic SOC Pipeline - Troubleshooting Record

Author: Tariq Hussain

## SOC-001 - Transient Kibana degradation

- Classification: Unexpected startup issue.
- Symptom: Docker reported healthy while Kibana's
  authenticated overall API status was degraded.
- Observed cause: Task Manager reported expired
  cold timestamps during initialisation.
- Additional observation: A transient licence retrieval
  error was logged. Its causal relationship is unconfirmed.
- Configuration weakness: Docker health check could match
  an available plugin rather than overall availability.
- Corrective action: Inspect plugin status and verify
  overall availability using the authenticated API.
- Recovery: Automatic, without container restart.
- Verification: All services and plugins available.
- Elasticsearch cluster: Green, 30/30 active shards.
- OOM terminations: None.
- Container restarts: Zero.
- Pending improvement: Refine Docker health check.
  Until then, authenticated API status is authoritative.

## SOC-002 - Provider service verification interruption

- Classification: Acceptance-script interruption.
- Symptom: Verification exited at the provider service
  checkpoint without printing a service PASS result.
- Investigation: Inspect SSH service, socket and listener,
  together with the other required provider services.
- Corrective action: Support socket-activated SSH and
  report every service result before evaluating acceptance.

### SOC-002 - Resolution confirmed

Ubuntu uses socket-activated SSH.
ssh.service was inactive, but ssh.socket was active
and port 22 was listening.
All provider availability checks passed.

## SOC-003 - Shared Linux audit subsystem

- Classification: Preventive architectural adaptation.
- Observation: Host auditd is already active.
- Risk: A competing container audit daemon could interfere
  with the shared kernel audit subsystem.
- Approach: Preserve host auditd and use dedicated
  laboratory filesystem watches.
- Collection: Export only matching laboratory audit events.
- Verification: Pending Task 2 execution.

### SOC-003 - Verification completed

Genuine scoped kernel audit events were captured.
Host auditd remained active without lost events.

## SOC-004 - Explicit ECS field mappings

- Classification: Preventive configuration improvement.
- Explicit IP, keyword and date mappings installed.
- Filebeat modules forward records to custom Logstash parsing.
- Audit collection uses incremental deduplicated export.
- Limitation: Audit export is explicitly invoked.

## SOC-005 - Valid null audit key incorrectly rejected

- Classification: Unexpected parser defect.
- Symptom: Two indexed audit documents carried
  the _grok_audit_key_failure tag.
- Root cause: The parser treated every key= token
  as a named key, including key=(null).
- Affected records: Audit rule management syscall records.
- Corrective action: Add a dedicated null-key branch.
- Normalisation: Valid null keys receive audit_key_absent.
- Regression testing: Four genuine-record fixtures passed.
- Data repair: Two targeted document updates.
- Verification: Original document IDs and all fields
  except corrected tags preserved.
- Final acceptance: Zero critical parsing errors.
- Evidence: Original failed documents and original
  Logstash pipeline preserved privately.
- No Elasticsearch indices deleted.

## SOC-006 - SSH authentication exit-code handling

- Classification: Unexpected acceptance-script defect.
- Symptom: Task 4 stopped at SSH exit code 255.
- Original expectation: sshpass exit code 5.
- Confirmed cause: SSH authentication rejection returned 255.
- Corrective action: Validate client error messages together
  with genuine server-side authentication failure records.
- Original error evidence preserved privately.
- The intentionally rejected authentication is a planned
  security simulation, not an infrastructure failure.

## SOC-007 - Terminal paste syntax interruption

- Classification: Unexpected command execution issue.
- Symptom: Bash reported unexpected opening and closing
  parentheses during final GitHub verification.
- Probable cause: Terminal paste interruption or duplicated
  command delimiters. Exact cause not confirmed.
- Impact: No observed impact on GitHub publishing.
- Verification: Local and remote commit hashes matched.
- Public artifact verification passed.
- All 91 tracked files and 30 graphics were preserved.
- Preventive action: Use shorter terminal command blocks.
- Status: Publishing integrity independently verified.

## SOC-008 - Interrupted runtime cleanup

- Classification: Unexpected cleanup interruption.
- Symptom: Laboratory ports 2222 and 5601 remained occupied.
- Cause: Previous cleanup did not finish. Terminal paste
  interruption is suspected but not conclusively established.
- Resolution: Repeated targeted container, image, network
  and temporary swap cleanup using shorter command blocks.
- Verification: Zero remaining containers and images.
- All four laboratory ports released.
- Three persistent recovery volumes deliberately retained.
- Provider access services preserved.

## SOC-009 - Ubuntu auxiliary service failures

- Classification: Host service warning.
- Affected services: apt-news.service and esm-cache.service.
- Symptom: Both services reported failed status.
- Root cause: Not established.
- Relationship to laboratory: Not established.
- Action: Private system journal diagnostics preserved.
- Verification: Diagnostic checksum passed.
- No provider service configuration modified.
- Status: Unresolved auxiliary service warning.
- Core provider access services remained operational.

## SOC-010 - Docker socket permission denied

- Classification: Shell permission issue.
- Symptom: Current shell could not access the Docker API.
- Root cause: Docker supplementary group membership was
  missing from the current shell's active credentials.
- Account membership in the Docker group was confirmed.
- Docker socket ownership and permissions were correct.
- Resolution: Used sudo docker for final verification.
- Verification: Docker resource inspection succeeded.
- No daemon restart or socket permission changes required.

## Final cleanup acceptance

- Laboratory containers remaining: 0.
- Docker images remaining: 0.
- Laboratory audit watches remaining: 0.
- Lost kernel audit events: 0.
- Temporary swap remaining: 0 bytes.
- Persistent recovery volumes retained: 3.
- Available disk space: approximately 20 GB.
- GitHub synchronisation verified.
- Private recovery checksums verified.
- All 30 portfolio graphics preserved.
- Final technical validation: 22/22 passed.
