# Laboratory Reproduction Notes

Author: Tariq Hussain

The repository preserves the tested component configurations,
detection definitions, investigation queries and curated evidence.

Deployment requires Ubuntu, Docker, Compose, private credentials,
dedicated laboratory bind mounts, and scoped audit rules.

Start Elasticsearch before configuring the Kibana service account
and deploying Kibana. Install the index template before starting
Logstash and Filebeat.

The original host preparation and victim provisioning steps
are not consolidated into an automated installer.

The original live validator requires private runtime artifacts
and historical manifests that are excluded from this public copy.

Use verify-public.sh to verify the published evidence.

Keep laboratory services isolated from untrusted networks.
