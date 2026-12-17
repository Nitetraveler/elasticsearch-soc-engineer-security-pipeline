#!/bin/bash
set -euo pipefail

mkdir -p /run/sshd /var/log/audit

ssh-keygen -A

rsyslogd -f /etc/rsyslog-soc.conf

/usr/sbin/sshd -t

exec /usr/sbin/sshd -D
