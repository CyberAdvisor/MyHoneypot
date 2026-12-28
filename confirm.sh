#!/bin/bash
# Makes the installation permanent, once you have shown that you can still get in.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
port=$(awk '$1 == "Port" {print $2}' /etc/ssh/sshd_config.d/00-honeypot.conf)
if [ -z "$(ss -Htn state established "sport = :$port")" ]; then
	echo "You are not signed in on port $port. Open a new window, sign in there, and try again."
	exit 1
fi
systemctl enable --quiet honeypot-firewall.service honeypot-decoy.socket honeypot-viewer.socket \
	honeypot-decoy.service honeypot-scan.service honeypot-signin.service honeypot-alert.service \
	honeypot-viewer.service honeypot-inventory.service honeypot-count.service
systemctl stop honeypot-rollback.timer 2>/dev/null || true
rm -f /etc/honeypot/unconfirmed
rm -rf /root/honeypot-keep	# left by update.sh, in case the install was undone
systemctl disable --quiet honeypot-undo.service
sync	# so that pulling the plug now cannot bring the undo back
echo "Confirmed. The honeypot is permanent and starts by itself after a reboot."
