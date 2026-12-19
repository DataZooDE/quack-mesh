FROM python:3.12-slim-trixie

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    iputils-ping \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/sshd /root/.ssh \
    && chmod 700 /root/.ssh \
    && ssh-keygen -A

RUN printf '%s\n' \
    'Port 22' \
    'PermitRootLogin prohibit-password' \
    'PubkeyAuthentication yes' \
    'PasswordAuthentication no' \
    'AllowTcpForwarding yes' \
    'GatewayPorts yes' \
    'PermitTunnel yes' \
    'ClientAliveInterval 30' \
    'ClientAliveCountMax 3' \
    'Subsystem sftp /usr/lib/openssh/sftp-server' \
    > /etc/ssh/sshd_config

CMD ["sh", "-c", "cp /keys/id_ed25519.pub /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys && exec /usr/sbin/sshd -D -e"]
