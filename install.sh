#!/bin/bash
# Installs the honeypot. See README.md.
#
#   sudo ./install.sh --admin ADDRESS [--vlan NUMBER]... [--name NAME] [--ssh-port NUMBER] [--no-count] [--check]
#
# --admin     the address (or small network) SSH will be allowed from
# --vlan      also join this tagged network; repeat it for each one
# --name      what the decoy and the Pi are called (default: a random name)
# --ssh-port  where your real SSH moves to (default 22022)
# --no-count  don't send the weekly usage count (see README.md)
# --check     look for problems and change nothing
#
# Everything is undone after 10 minutes, or at the next restart if that comes
# first, unless you run "sudo honeypot-confirm". So a mistake cannot lock you out.
set -Eeuo pipefail
cd "$(dirname "$(readlink -f "$0")")"

ADMIN='' VLANS='' NAME='' SSH_PORT=22022 COUNT=yes CHECK_ONLY=no
SERVICES=(honeypot-firewall.service honeypot-decoy.socket honeypot-viewer.socket
          honeypot-decoy.service honeypot-scan.service honeypot-signin.service
          honeypot-alert.service honeypot-viewer.service honeypot-inventory.service
          honeypot-count.service)
# Turned off if present, because a honeypot on a cable needs none of them:
# Bluetooth, Wi-Fi, printing, network file sharing (NFS) and mobile modems.
UNUSED=(bluetooth.service wpa_supplicant.service cups.service cups.socket cups.path
        cups-browsed.service rpcbind.service rpcbind.socket nfs-blkmap.service
        ModemManager.service)

while [ $# -gt 0 ]; do
	case $1 in
		--admin|--vlan|--name|--ssh-port)
			[ $# -ge 2 ] || { echo "$1 needs a value"; exit 2; }
			case $1 in
				--admin) ADMIN=$2 ;;
				--vlan) VLANS+=" $2" ;;
				--name) NAME=$2 ;;
				--ssh-port) SSH_PORT=$2 ;;
			esac
			shift 2 ;;
		--no-count) COUNT=no; shift ;;
		--check) CHECK_ONLY=yes; shift ;;
		*) echo "Unknown option: $1"; exit 2 ;;
	esac
done

default_device() {	# the network connection that leads to the internet
	ip -o route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}'
}
refresh_updates() {	# fetch the lists of updates, or say why not
	local try output
	for try in 1 2 3 4 5 6; do
		output=$(LC_ALL=C apt-get update -qq -o APT::Update::Error-Mode=any 2>&1) && return
		[[ $output == *"Could not get lock"* ]] || break
		echo "The system is busy checking for updates by itself. Trying again in 20 seconds."
		sleep 20
	done
	echo "$output"
	return 1
}

# --- Checks: nothing is changed until all of these pass ----------------------
problems=0
need() {	# need "what should be true" command...
	local what=$1; shift
	if "$@" >/dev/null 2>&1; then echo "  ok       $what"
	else echo "  PROBLEM  $what"; problems=$((problems + 1)); fi
}
version_at_least() { [ "$(printf '%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }
systemd_ok() { version_at_least "$(systemctl --version | awk 'NR==1 {print $2}')" 247; }
python_ok() { python3 -c 'import sys; sys.exit(sys.version_info < (3, 9))'; }
answers_ok() { python3 -EsB src/configure.py --admin "$ADMIN" --ssh-port "$SSH_PORT" ${NAME:+--name "$NAME"}; }
rules_ok() {	# without nftables yet, this is checked while installing
	! command -v nft || python3 -EsB src/configure.py --admin "$ADMIN" --ssh-port "$SSH_PORT" --show-firewall | nft -c -f -
}
vlans_ok() {	# each a number in range, and none given twice
	local vlan
	for vlan in $VLANS; do [[ $vlan =~ ^[1-9][0-9]{0,3}$ ]] && ((vlan <= 4094)) || return 1; done
	[ -z "$(printf '%s\n' $VLANS | sort | uniq -d)" ]
}
key_ok() {
	local home; home=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)
	grep -Eq '^[^#]*(ssh-|ecdsa-|sk-)' "$home/.ssh/authorized_keys"
}
sshd_ok() {
	sshd -t && grep -Eqi '^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf' /etc/ssh/sshd_config &&
		! grep -Eqis '^\s*(Port|ListenAddress)\s' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf
}
ssh_service_ok() { systemctl is-active ssh.service && ! systemctl is-active ssh.socket; }
ports_free() {	# port 22 is excused, because the real SSH is about to move off it
	! ss -Hltn | awk '{print $4}' | sed 's/.*://' |
		grep -Exq "21|23|80|443|445|3389|5000|5555|5900|8080|$SSH_PORT"
}
nft_ok() { command -v nft || apt-cache show nftables; }
no_other_firewall() { ! systemctl is-active ufw firewalld docker; }
no_firewall_at_startup() { ! systemctl is-enabled nftables netfilter-persistent; }	# they would erase ours
cable_ok() {	# Wi-Fi is about to be turned off
	local device; device=$(default_device)
	[ -n "$device" ] && [ ! -e "/sys/class/net/$device/wireless" ]
}
not_installed() { [ ! -e /etc/honeypot ] && [ ! -e /opt/honeypot ]; }

[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }
echo "Checking this device:"
need "systemd 247 or newer" systemd_ok
need "Python 3.9 or newer" python_ok
need "--admin is one address or a small network, --ssh-port is 1024-32767 and unused by a decoy, and any --name is up to 15 letters, digits or hyphens" answers_ok
need "you can already sign in with an SSH key" key_ok
need "SSH uses standard settings, with no custom port" sshd_ok
need "SSH runs as the usual ssh service" ssh_service_ok
need "the decoy ports are free" ports_free
need "the nftables firewall is available" nft_ok
need "the system accepts the firewall rules" rules_ok
need "no ufw, firewalld or Docker is running" no_other_firewall
need "no other firewall loads at startup (if one does: sudo systemctl disable nftables netfilter-persistent)" no_firewall_at_startup
need "the honeypot is not already installed" not_installed
need "the Pi is connected by cable, not Wi-Fi" cable_ok
need "the Pi can reach a mail server on the internet (port 587)" python3 -EsB src/mail.py
if [ -n "$VLANS" ]; then
	need "each --vlan is a different number from 1 to 4094" vlans_ok
	need "NetworkManager is running, to join the other networks" systemctl is-active NetworkManager
fi
if [ $problems -gt 0 ]; then echo "$problems problem(s) found. Nothing was changed."; exit 1; fi
echo "All checks passed."
if [ $CHECK_ONLY = yes ]; then echo "Nothing was changed."; exit 0; fi

# --- Install -----------------------------------------------------------------
echo "Getting what the installer needs..."
refresh_updates || {
	echo "The update servers could not be reached. Check the Pi's internet connection, date and time,"
	echo "then try again. Nothing was changed."
	exit 1
}
had_updater=$(dpkg-query -W -f='${db:Status-Status}' unattended-upgrades 2>/dev/null || true)
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=300 \
	nftables unattended-upgrades >/dev/null || {
	echo "Two system packages could not be installed; the reason is above. The honeypot was not installed."
	exit 1
}
# Its own on switch. Ours replaces it, so that uninstalling turns updates off again.
[ "$had_updater" = installed ] || rm -f /etc/apt/apt.conf.d/20auto-upgrades

undo() {
	trap - ERR INT TERM
	echo "Something went wrong, so everything is being undone."
	bash ./uninstall.sh
	exit 1
}
trap undo ERR INT TERM

echo "Installing..."
groupadd --system honeypot
for name in decoy scan signin alert viewer inventory count; do
	useradd --system --gid honeypot --no-create-home --home-dir /nonexistent \
		--shell /usr/sbin/nologin "hp-$name"
done

install -d -m 755 /opt/honeypot /etc/honeypot
install -m 644 src/*.py images/logo.svg units/firewall.nft units/honeypot-decoy.socket /opt/honeypot/
install -m 755 uninstall.sh /opt/honeypot/
install -m 755 confirm.sh /usr/local/sbin/honeypot-confirm
chmod 755 /opt/honeypot/email_setup.py
ln -s /opt/honeypot/email_setup.py /usr/local/sbin/honeypot-email

install -d -m 755 /var/lib/honeypot
for name in decoy scan signin alert viewer inventory count; do	# before any starts: the decoy's unit names the others'
	install -d -m 750 -o "hp-$name" -g honeypot "/var/lib/honeypot/$name"
done

install -m 644 units/*.service units/honeypot-viewer.socket /etc/systemd/system/
for name in decoy scan signin alert viewer inventory count; do
	install -D -m 644 units/hardening.conf "/etc/systemd/system/honeypot-$name.service.d/hardening.conf"
done

python3 -EsB /opt/honeypot/configure.py --admin "$ADMIN" --ssh-port "$SSH_PORT" ${NAME:+--name "$NAME"} \
	--alerter-id "$(id -u hp-alert)" --inventory-id "$(id -u hp-inventory)" \
	--counter-id "$(id -u hp-count)" \
	--etc /etc/honeypot --units /etc/systemd/system
chmod 640 /etc/honeypot/*
chown root:honeypot /etc/honeypot/persona.json
# Only the alerter may read the mail password. Its group is shared, so it owns the file.
chown hp-alert:root /etc/honeypot/alert.json
chmod 400 /etc/honeypot/alert.json
nft -c -f /etc/honeypot/firewall.nft

# From here on the network is affected, so set up both ways of undoing it first:
# a timer, and a startup job in case a restart wipes the timer.
touch /etc/honeypot/unconfirmed
systemctl enable --quiet honeypot-undo.service
sync
systemd-run --quiet --unit=honeypot-rollback --on-active=10min /opt/honeypot/uninstall.sh

settings=(net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
          net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.rp_filter=2
          kernel.dmesg_restrict=1 kernel.kptr_restrict=1)	# hide the kernel's messages and addresses
for setting in "${settings[@]}"; do
	key=${setting%=*}
	[ -e "/proc/sys/${key//.//}" ] || continue
	echo "$key=$(sysctl -n "$key")" >> /etc/honeypot/previous-sysctl.conf
	echo "$setting" >> /etc/sysctl.d/90-honeypot.conf
done
sysctl -q -p /etc/sysctl.d/90-honeypot.conf

for unit in "${UNUSED[@]}"; do
	[ "$(systemctl show -P LoadState "$unit")" = loaded ] || continue
	echo "$unit $(systemctl show -P ActiveState "$unit")" >> /etc/honeypot/previous-services
done
if [ -e /etc/honeypot/previous-services ]; then
	sync
	# Masked, not just disabled, so that nothing else can start them.
	awk '{print $1}' /etc/honeypot/previous-services | xargs systemctl mask --quiet --now
fi

install -m 644 units/updates.conf /etc/apt/apt.conf.d/52honeypot

# Take the decoy's name, so the Pi's real one does not give it away. This comes
# before joining other networks, which are told the name.
name=$(python3 -c 'import json; print(json.load(open("/etc/honeypot/persona.json"))["name"])')
hostname > /etc/honeypot/previous-hostname
echo "127.0.1.1 $name # honeypot" >> /etc/hosts
if [ -d /etc/cloud ] && [ ! -e /etc/cloud/cloud-init.disabled ]; then
	# Otherwise cloud-init, in newer Raspberry Pi OS, puts the old name back at startup.
	echo "# honeypot" > /etc/cloud/cloud-init.disabled
fi
hostnamectl set-hostname "$name"
systemctl try-restart avahi-daemon.service 2>/dev/null || true	# announces the name

if [ -n "$VLANS" ]; then
	parent=$(default_device)
	for vlan in $VLANS; do
		nmcli connection add type vlan con-name "hp-vlan$vlan" ifname "hp-vlan$vlan" \
			dev "$parent" id "$vlan" ipv4.never-default yes ipv4.ignore-auto-dns yes \
			ipv6.never-default yes ipv6.ignore-auto-dns yes >/dev/null
		nmcli --wait 30 connection up "hp-vlan$vlan" >/dev/null || {
			echo "VLAN $vlan gave no address. Check its number, that the Pi's switch port"
			echo "carries it, and that the network hands out addresses (DHCP)."
			false
		}
	done
fi

cat > /etc/ssh/sshd_config.d/00-honeypot.conf <<-END
	# Moves the real SSH off port 22, where the decoy listens. Keys only.
	Port $SSH_PORT
	PasswordAuthentication no
	KbdInteractiveAuthentication no
	PermitRootLogin no
	X11Forwarding no
	END
sshd -t
systemctl restart ssh

systemctl daemon-reload
systemctl start "${SERVICES[@]}"
sleep 5
for unit in "${SERVICES[@]}"; do
	systemctl is-active --quiet "$unit" || { echo "$unit did not start."; false; }
done

if [ $COUNT = no ]; then	# in time: the first count would not go out for a day
	echo '{"on": false}' | install -m 640 -o hp-viewer -g honeypot /dev/stdin /var/lib/honeypot/viewer/counting.json
fi

echo "Checking that updates and email can get out through the new firewall..."
refresh_updates || { echo "The update servers can no longer be reached."; false; }
setpriv --reuid=hp-alert --regid=honeypot --clear-groups python3 -EsB /opt/honeypot/mail.py ||
	{ echo "Mail servers can no longer be reached."; false; }
trap - ERR INT TERM

echo
echo "Installed, but NOT yet permanent. It is undone in 10 minutes, or if the Pi restarts, unless you confirm."
echo
echo "Name:        $name (was $(cat /etc/honeypot/previous-hostname))"
echo "Addresses:   $(ip -4 -o addr show scope global | awk '{sub("/.*", "", $4); printf "%s (%s)  ", $4, $2}')"
echo "SSH port:    $SSH_PORT, only from $ADMIN"
echo
if [ $COUNT = yes ]; then
	echo "Once a week, starting tomorrow, the honeypot tells its author that it is running. It sends its"
	echo "version number and whether device scanning is on, and nothing else. To turn this off, use"
	echo "\"Usage count\" on your web page."
	echo
fi
echo "Keep this window open. In a NEW window, sign in on port $SSH_PORT and run: sudo honeypot-confirm"
echo "After that, run this there to get alerts by email: sudo honeypot-email"
