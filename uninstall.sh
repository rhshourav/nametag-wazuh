#!/usr/bin/env bash
# NameTag uninstaller · Created by rhshourav
# Removes the program and services. Never touches client_names.csv, ip_names.csv or any Wazuh file.
# Your NameTag users, settings and audit log are kept unless you add --purge.
set -euo pipefail
PURGE=0; [[ ${1:-} == "--purge" ]] && PURGE=1
[[ $(id -u) -eq 0 ]] || { echo "Run as root: sudo ./uninstall.sh [--purge]" >&2; exit 1; }
echo "Stopping and removing the NameTag services"
for u in nametag nametag-firewall; do systemctl disable --now "$u" 2>/dev/null || true; rm -f "/etc/systemd/system/$u.service"; done
systemctl daemon-reload
nft delete table inet nametag 2>/dev/null || true
rm -rf /opt/nametag /usr/local/sbin/nametag-admin
# Put file permissions back exactly as they were before NameTag changed them: newest snapshot first,
# so the oldest (original) state is what remains.
for snap in $(ls /var/lib/nametag/rollback/geoip-acl-*.txt 2>/dev/null | sort -r); do
  echo "Restoring permissions from $snap"; setfacl --restore="$snap" || echo "Could not restore automatically; see $snap"
done
if [[ $PURGE -eq 1 ]]; then
  read -r -p "This deletes NameTag's users, settings, audit log and certificates. Type DELETE to continue: " a
  [[ $a == DELETE ]] || { echo "Cancelled; nothing more was removed."; exit 1; }
  rm -rf /var/lib/nametag /etc/nametag; userdel nametag 2>/dev/null || true; echo "Purged."
else echo "Kept /etc/nametag and /var/lib/nametag. Re-run with --purge to remove them too."; fi
echo "Your name files were not touched."
