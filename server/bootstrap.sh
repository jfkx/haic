#!/bin/sh
# Jednorázová příprava serveru pro haic. Spouští se jako root (ručně,
# přes scripts/bootstrap-server.sh nebo z cloud-init).
#
# Použití: bootstrap.sh <adresář>
# Adresář obsahuje:
#   authorized_keys   veřejný klíč kontejneru s Claude Code (pro uživatele haic)
#   allowed_signers   veřejný klíč pro ověření podpisu balíků helperů
#   bundle.tar        podepsaný balík helperů (z větve helpers-release)
#   bundle.tar.sig    jeho podpis
#
# Idempotentní – opakované spuštění jen aktualizuje klíče a helpery.
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin

src=${1:?usage: bootstrap.sh <dir>}
for f in authorized_keys allowed_signers bundle.tar bundle.tar.sig; do
    [ -s "$src/$f" ] || { echo "bootstrap: missing $src/$f" >&2; exit 2; }
done
[ "$(id -u)" -eq 0 ] || { echo "bootstrap: must run as root" >&2; exit 2; }
command -v ssh-keygen >/dev/null || { echo "bootstrap: ssh-keygen missing (openssh-client)" >&2; exit 1; }

# 1) Uživatel haic, přihlášení jen klíčem.
id haic >/dev/null 2>&1 || useradd -m -s /bin/bash -c "haic controller" haic
install -d -o haic -g haic -m 700 /home/haic/.ssh
install -o haic -g haic -m 600 "$src/authorized_keys" /home/haic/.ssh/authorized_keys

# 2) sudo jen na pomocné skripty.
tmp=/etc/sudoers.d/.haic.tmp
printf '%s\n' \
    '# haic: sudo jen na pomocne skripty (spravuje server/bootstrap.sh)' \
    'haic ALL=(root) NOPASSWD: /usr/local/sbin/haic-*' > "$tmp"
chmod 440 "$tmp"
visudo -cf "$tmp" >/dev/null
mv -f "$tmp" /etc/sudoers.d/haic

# 3) Klíč pro ověřování balíků – mění ho jen bootstrap.
install -d -o root -g root -m 755 /usr/local/sbin /usr/local/lib/haic
install -o root -g root -m 644 "$src/allowed_signers" /usr/local/lib/haic/allowed_signers

# 4) Helpery: ověřit podpis, vzít haic-update z balíku a nechat ho
#    nainstalovat celý balík (ten podpis ověří znovu).
ssh-keygen -Y verify -f /usr/local/lib/haic/allowed_signers -I haic-release \
    -n haic-helpers -s "$src/bundle.tar.sig" < "$src/bundle.tar"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xf "$src/bundle.tar" -C "$work" --no-same-owner sbin/haic-update
tar -cf - -C "$src" bundle.tar bundle.tar.sig | bash "$work/sbin/haic-update" install

echo "bootstrap: done"
