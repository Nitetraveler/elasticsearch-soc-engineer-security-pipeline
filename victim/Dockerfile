FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        openssh-server \
        sudo \
        rsyslog \
        auditd \
        ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash analyst && \
    useradd -m -s /bin/bash lowpriv && \
    mkdir -p /run/sshd /var/log/audit && \
    rm -f /etc/ssh/ssh_host_*

COPY sshd_config /etc/ssh/sshd_config
COPY rsyslog.conf /etc/rsyslog-soc.conf
COPY start.sh /start.sh

RUN chmod 755 /start.sh

EXPOSE 22

CMD ["/start.sh"]
