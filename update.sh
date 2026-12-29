#!/bin/bash
# Replaces an installed honeypot with this version. Takes the options of
# install.sh. See "Installing a new version" in README.md.
#
# Your email settings, network names, device list and other settings are kept in
# $KEEP until honeypot-confirm deletes them. So if anything goes wrong, or the
# install is undone, running the same command again still has them.
set -Eeuo pipefail
cd "$(dirname "$(readlink -f "$0")")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
KEEP=/root/honeypot-keep
STATE=/var/lib/honeypot

# Wrong options, unusable firewall rules and another firewall are caught before the old version is removed. The other checks cannot
# pass while it is installed; install.sh makes them again.
checks=$(./install.sh "$@" --check) || true
if [[ $checks != *"Checking this device:"* ]] || grep -E 'PROBLEM  (--admin|each --vlan|the system accepts|no ufw|no other firewall)' <<<"$checks"; then
	echo "${checks%%Checking*}"
	echo "Check the options you gave, and turn off any other firewall named above. If neither is the cause,"
	echo "this version does not suit the Pi's system."
	echo "Nothing was changed."
	exit 1
fi

if [ ! -d $KEEP ]; then
	[ -s /etc/honeypot/alert.json ] || { echo "The honeypot is not installed. Use install.sh instead."; exit 1; }
	rm -rf $KEEP.new
	mkdir -m 700 $KEEP.new
	cp /etc/honeypot/alert.json $KEEP.new/
	for file in viewer/scanning.json viewer/devices.json viewer/counting.json viewer/muted.json viewer/removed.json inventory/devices.json; do
		[ ! -e $STATE/$file ] || install -D -m 600 $STATE/$file $KEEP.new/$file
	done
	sync
	mv $KEEP.new $KEEP
fi
if [[ " $* " == *" --no-count "* ]]; then	# wins over an earlier choice
	install -d -m 700 $KEEP/viewer
	echo '{"on": false}' > $KEEP/viewer/counting.json
fi
trap 'echo; echo "The new version was not installed. The reason is above. Your settings are safe on the Pi:"
	echo "put the problem right, then run the same command again."' ERR

[ ! -x /opt/honeypot/uninstall.sh ] || /opt/honeypot/uninstall.sh
./install.sh "$@"

systemctl stop honeypot-viewer.socket honeypot-{alert,inventory,scan,viewer}.service
cat $KEEP/alert.json > /etc/honeypot/alert.json		# keeps the new file's owner
for part in viewer inventory; do
	[ -d $KEEP/$part ] || continue
	for file in $KEEP/$part/*.json; do
		install -m 640 -o "hp-$part" -g honeypot "$file" $STATE/$part/
	done
done
# Made in the few seconds before the device list was back, so it would report every device as new.
rm -f $STATE/alert/state.json
systemctl start honeypot-viewer.socket honeypot-{alert,inventory,scan,viewer}.service
echo
echo "Settings and device list kept."
