FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates python3 nginx openssl
WORKDIR /root/trial
COPY . .
RUN install -m 755 release-systemctl /usr/bin/systemctl && mkdir -p /etc/systemd/system
