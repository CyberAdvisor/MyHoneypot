#!/bin/bash
# Checks the honeypot from your Mac, using only tools that come with macOS.
#
#   ./mac-test.sh USER@ADDRESS [SSH-PORT]
#
# It touches every decoy, so expect an alert or two by email.
LOGIN=${1:?"Usage: ./mac-test.sh USER@ADDRESS [SSH-PORT]"}
PORT=${2:-22022}
PI=${LOGIN#*@}
MARK=test-$RANDOM$RANDOM        # makes this run's events easy to find
failed=0

result() {	# result "description" command...   passes if the command succeeds
	local what=$1; shift
	if "$@"; then echo "pass  $what"; else echo "FAIL  $what"; failed=$((failed + 1)); fi
}
opens() { nc -z -G 3 -w 3 "$PI" "$1" >/dev/null 2>&1; }
closed() { ! opens "$1"; }
greets() { sleep 1 | nc -G 3 -w 3 "$PI" "$1" 2>/dev/null | LC_ALL=C grep -aq "$2"; }
login_page() { curl -s -m 5 "http://$PI:$1/" | grep -q "Sign in"; }
refuses_tls() { openssl s_client -connect "$PI:443" </dev/null 2>&1 | grep -q "handshake failure"; }
asks_for_key() { { printf 'CNXN'; sleep 1; } | nc -G 3 -w 3 "$PI" 5555 2>/dev/null | LC_ALL=C grep -aq "^AUTH"; }
events() {	# read the honeypot's own record, through SSH
	printf 'GET /events.json HTTP/1.0\r\nHost: localhost\r\n\r\n' |
		ssh -p "$PORT" -W 127.0.0.1:8080 "$LOGIN"
}
recorded() { grep -q "$1" <<<"$record"; }
key_only() {
	ssh -p "$PORT" -o PubkeyAuthentication=no -o BatchMode=yes -o ConnectTimeout=5 "$LOGIN" true 2>&1 |
		grep -q "Permission denied (publickey)"
}

echo "Decoys:"
result "FTP answers" greets 21 "^220 "
result "SSH answers" greets 22 "^SSH-2.0-"
result "Telnet answers" greets 23 "login:"
result "Web login answers" login_page 80
result "Secure web answers" refuses_tls
result "File sharing is open" opens 445
result "Remote Desktop is open" opens 3389
result "NAS login answers" login_page 5000
result "Android debugging answers" asks_for_key
result "VNC answers" greets 5900 "^RFB "

echo "Protection:"
result "Your web page cannot be reached from the network" closed 8080
result "Your SSH refuses anyone without a key" key_only

name=$(ssh -p "$PORT" "$LOGIN" hostname)
result "The Pi's own name matches the decoy" greets 21 "^220 $name FTP"

# Asked from inside the Pi. Your gateway stands in for any other device of yours.
contained() {
	ssh -p "$PORT" "$LOGIN" 'gateway=$(ip route show default | cut -d" " -f3 | head -1)
		[ -n "$gateway" ] && ! timeout 5 bash -c "</dev/tcp/$gateway/443" 2>/dev/null'
}
updates_on() {
	ssh -p "$PORT" "$LOGIN" 'systemctl -q is-active apt-daily.timer && systemctl -q is-active apt-daily-upgrade.timer &&
		[ "$(apt-config dump --format %v%n APT::Periodic::Unattended-Upgrade)" = 1 ]'
}
unused_off() {
	! ssh -p "$PORT" "$LOGIN" systemctl is-active bluetooth wpa_supplicant cups rpcbind | grep -qx active
}
result "The Pi cannot connect to your other devices" contained
result "Automatic updates are on" updates_on
result "Bluetooth, Wi-Fi, printing and NFS are off" unused_off

echo "Detection (about 20 seconds):"
curl -s -m 5 -o /dev/null -d "username=$MARK-name&password=$MARK-secret" "http://$PI/login"
for port in 101 102 103 104 105 106 107 108; do nc -z -G 1 -w 1 "$PI" "$port" >/dev/null 2>&1 & done
wait
sleep 15
record=$(events)
me=$(ssh -p "$PORT" "$LOGIN" "echo \$SSH_CONNECTION" | cut -d' ' -f1)
result "The username was recorded" recorded "$MARK-name"
result "The password was recorded" recorded "$MARK-secret"
result "The port scan was detected" recorded "\"kind\": \"scan\", \"source\": \"$me\""
result "Your own real sign-in was noticed" recorded "\"kind\": \"signin\", \"source\": \"$me\""
result "Your Mac's MAC address was recorded" recorded "\"kind\": \"scan\", \"source\": \"$me\"[^}]*\"mac\": \"[0-9a-f][0-9a-f]:"

echo "Flood:"
for _ in $(seq 60); do nc -z -G 1 -w 1 "$PI" 21 >/dev/null 2>&1 & done
wait
result "Decoys still answer after 60 quick connections" greets 21 "^220 "

echo
if [ $failed = 0 ]; then echo "All tests passed."; else echo "$failed test(s) failed."; exit 1; fi
