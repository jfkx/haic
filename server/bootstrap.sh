#!/bin/sh
# One-time preparation of a server for haic. Runs as root (by hand, via
# scripts/bootstrap-server.sh or from cloud-init).
#
# Usage: bootstrap.sh <directory>
# The directory contains:
#   authorized_keys   public key(s) of the controller(s) (for user haic)
#   allowed_signers   public key for verifying helper bundle signatures
#   bundle.tar        signed helper bundle (from the helpers-release branch)
#   bundle.tar.sig    its signature
#   harden            (optional, empty) also harden SSH and postfix, see 5)
#
# Idempotent – running it again only updates keys and helpers.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

src=${1:?usage: bootstrap.sh <dir>}
for f in authorized_keys allowed_signers bundle.tar bundle.tar.sig; do
    [ -s "$src/$f" ] || { echo "bootstrap: missing $src/$f" >&2; exit 2; }
done
[ "$(id -u)" -eq 0 ] || { echo "bootstrap: must run as root" >&2; exit 2; }
command -v ssh-keygen >/dev/null || { echo "bootstrap: ssh-keygen missing (openssh-client)" >&2; exit 1; }

# 1) User haic, key-only login.
id haic >/dev/null 2>&1 || useradd -m -s /bin/bash -c "haic controller" haic
install -d -o haic -g haic -m 700 /home/haic/.ssh
install -o haic -g haic -m 600 "$src/authorized_keys" /home/haic/.ssh/authorized_keys

# 2) sudo only for the helper scripts.
tmp=/etc/sudoers.d/.haic.tmp
printf '%s\n' \
    '# haic: sudo only for the helper scripts (managed by server/bootstrap.sh)' \
    'haic ALL=(root) NOPASSWD: /usr/local/sbin/haic-*' > "$tmp"
chmod 440 "$tmp"
visudo -cf "$tmp" >/dev/null
mv -f "$tmp" /etc/sudoers.d/haic

# 3) Bundle verification key – changed only by bootstrap.
install -d -o root -g root -m 755 /usr/local/sbin /usr/local/lib/haic
install -o root -g root -m 644 "$src/allowed_signers" /usr/local/lib/haic/allowed_signers

# 4) Helpers: verify the signature, take haic-update from the bundle and let
#    it install the whole bundle (it verifies the signature again).
ssh-keygen -Y verify -f /usr/local/lib/haic/allowed_signers -I haic-release \
    -n haic-helpers -s "$src/bundle.tar.sig" < "$src/bundle.tar"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xf "$src/bundle.tar" -C "$work" --no-same-owner sbin/haic-update
tar -cf - -C "$src" bundle.tar bundle.tar.sig | bash "$work/sbin/haic-update" install

# 5) Optional hardening (scripts/bootstrap-server.sh --harden, cloud-init.sh --harden).
if [ -f "$src/harden" ]; then
    # SSH: keys only, no root login (key-only if root already uses keys),
    # no SHA-1 / 64-bit MACs, no X11 forwarding (a server has no use for it;
    # TCP forwarding stays – editors' remote sessions and DB tunnels need
    # it, haic's Match blocks restrict it for site users). "10-" sorts before cloud-init's drop-in and
    # sshd uses the first value of each keyword.
    conf=/etc/ssh/sshd_config.d/10-haic-hardening.conf
    root_login=no
    if [ -s /root/.ssh/authorized_keys ]; then
        root_login=prohibit-password
        echo "bootstrap: root logs in with SSH keys – root login stays key-only"
    fi
    install -d -m 755 /etc/ssh/sshd_config.d
    printf '%s\n' '# Managed by haic bootstrap (--harden).' \
        'PasswordAuthentication no' 'KbdInteractiveAuthentication no' "PermitRootLogin $root_login" \
        'X11Forwarding no' \
        'MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com' > "$conf"
    chmod 644 "$conf"
    if sshd -t; then
        systemctl reload ssh 2>/dev/null || systemctl reload sshd
        echo "bootstrap: SSH hardened ($conf) – check a new key login before closing this session"
    else
        rm -f "$conf"
        echo "bootstrap: sshd -t failed, SSH hardening not applied" >&2
        exit 1
    fi
    # postfix: local mail only – no SMTP listener, and site users (w<hash>)
    # and www-data may not submit mail. cron, sudo etc. still mail root.
    if command -v postconf >/dev/null; then
        printf '%s\n' '# Managed by haic bootstrap (--harden): users who may not send mail.' \
            '/^w[0-9a-f]{8}$/ deny' '/^www-data$/ deny' > /etc/postfix/haic-no-submit.regexp
        postconf -e 'master_service_disable = inet' \
            'authorized_submit_users = !regexp:/etc/postfix/haic-no-submit.regexp, static:anyone'
        systemctl restart postfix
        echo "bootstrap: postfix local only (no port 25, websites cannot submit mail)"
    fi
fi

echo "bootstrap: done"
echo "bootstrap: SSH host keys of this server – pin them in the instance inventory (host_keys):"
for f in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub; do
    [ -f "$f" ] && echo "  - $(cut -d' ' -f1,2 "$f")"
done
