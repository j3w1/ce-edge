#!/bin/bash
# Only inside the disposable hosted runner's private network namespace.
set -euo pipefail
test "$(readlink /proc/self/ns/net)" != "$(readlink /proc/1/ns/net)"
work=$(mktemp -d)
useradd -M -d /var/empty -s /bin/sh -p '*' gateway-test
install -d -m 755 /var/empty /run/sshd /usr/local/lib/ce-edge /etc/ce-edge
install -d -m 700 /var/lib/ce-edge
(umask 077; set -C; echo '{"schema":"ce-edge-routes/v1","routes":{},"previous":{}}' > /var/lib/ce-edge/routes.json)
install -m 755 ce-edge-rpc /usr/local/bin/
install -m 755 forced /usr/local/lib/ce-edge/
install -m 644 *.py /usr/local/lib/ce-edge/
echo 'gateway-test ALL=(root) NOPASSWD: /usr/local/bin/ce-edge-rpc --caller team' > /etc/sudoers.d/gateway-test
chmod 440 /etc/sudoers.d/gateway-test
echo '{"web.example.com":{"owner":"team","kind":"preview","targets":["192.0.2.1:20000"],"health_path":"/"}}' > /etc/ce-edge/grants.json
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
ssh-keygen -q -t ed25519 -N '' -f "$work/caller"
printf 'restrict,command="/usr/local/lib/ce-edge/forced team" %s\n' "$(cat "$work/caller.pub")" > /var/empty/authorized_keys
chmod 644 /var/empty/authorized_keys
printf '127.0.0.1 %s\n' "$(cat "$work/host.pub")" > "$work/known_hosts"
cat > "$work/sshd_config" <<EOF
ListenAddress 127.0.0.1
PidFile $work/pid
HostKey $work/host
AuthorizedKeysFile /var/empty/authorized_keys
AuthenticationMethods publickey
PermitUserEnvironment no
AllowUsers gateway-test
EOF
/usr/sbin/sshd -f "$work/sshd_config"
client=(ssh -T -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
        -o UserKnownHostsFile="$work/known_hosts" -i "$work/caller" gateway-test@127.0.0.1)
echo '{"api_version":"ce-edge/v1","op":"route.list","params":{}}' | "${client[@]}" |
  python3 -c 'import json,sys; assert json.load(sys.stdin)["ok"] is True'
if "${client[@]}" id > "$work/reply"; then exit 1; fi
grep -q 'forced command only' "$work/reply"
