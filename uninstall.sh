#!/bin/bash
# Removes everything install.sh added, including the event history, and puts
# SSH back on port 22 and the Pi's own name back. Safe to run after a partial
# install, and again if it was interrupted.
main() {	# read whole before running, because it deletes its own file
	[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
	systemctl stop honeypot-rollback.timer 2>/dev/null
	systemctl disable --now honeypot-{decoy,viewer}.socket \
		honeypot-{decoy,scan,signin,alert,viewer,inventory,count,firewall}.service 2>/dev/null
	nft delete table inet honeypot 2>/dev/null
	rm -rf /etc/systemd/system/honeypot-{decoy,viewer}.socket \
		/etc/systemd/system/honeypot-{decoy,scan,signin,alert,viewer,inventory,count,firewall}.service{,.d}
	systemctl daemon-reload

	if [ -e /etc/ssh/sshd_config.d/00-honeypot.conf ]; then
		rm /etc/ssh/sshd_config.d/00-honeypot.conf
		systemctl restart ssh
	fi
	for connection in $(nmcli -g NAME connection show 2>/dev/null | grep '^hp-vlan'); do
		nmcli connection delete "$connection" >/dev/null 2>&1
	done
	if [ -s /etc/honeypot/previous-hostname ]; then
		hostnamectl set-hostname "$(cat /etc/honeypot/previous-hostname)"
		sed -i '/ # honeypot$/d' /etc/hosts
		grep -qs '^# honeypot$' /etc/cloud/cloud-init.disabled && rm /etc/cloud/cloud-init.disabled
		systemctl try-restart avahi-daemon.service 2>/dev/null
	fi
	if [ -s /etc/honeypot/previous-services ]; then
		awk '{print $1}' /etc/honeypot/previous-services | xargs systemctl unmask --quiet
		# Not waited for: at startup, they may be waiting for this to finish.
		awk '$2 == "active" {print $1}' /etc/honeypot/previous-services |
			xargs -r systemctl start --no-block
	fi
	rm -f /etc/apt/apt.conf.d/52honeypot
	rm -f /etc/sysctl.d/90-honeypot.conf
	[ -e /etc/honeypot/previous-sysctl.conf ] && sysctl -q -p /etc/honeypot/previous-sysctl.conf

	for name in decoy scan signin alert viewer inventory count; do userdel "hp-$name" 2>/dev/null; done
	groupdel honeypot 2>/dev/null
	rm -rf /var/lib/honeypot /usr/local/sbin/honeypot-{confirm,email} /etc/honeypot /opt/honeypot
	# Last, so that an interrupted undo is finished at the next start. Not --now:
	# this may be the very job that is running.
	systemctl disable honeypot-undo.service 2>/dev/null
	rm -f /etc/systemd/system/honeypot-undo.service
	systemctl daemon-reload
	echo "The honeypot has been removed. SSH is back on port 22."
	exit 0
}
main
