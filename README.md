# <img src="images/logo.svg" alt="" width="32" height="32" align="top"> My Honeypot

**Current version 1.3.1**

[View changelog](CHANGELOG.md)

**A free early warning for your home network, on a Raspberry Pi**

My Honeypot is a device nobody has a reason to touch. It offers fake services and emails you when someone tries them, or scans it. It records each visitor's IP and MAC address, and any username and password they try.

**New in 1.3.1:** each part's memory limit now works on Raspberry Pi OS.

**New in 1.1.0:** it can also list the devices on your networks, and email you when a new one appears. This is off until you turn it on: see [Device scanning](#device-scanning).

<img src="images/alert-email.png" alt="An alert email saying which device touched a decoy, what it did and what to do" width="620">

*An alert email, with made-up details.*

<img src="images/devices-page.png" alt="My Honeypot Devices showing scan status, new or returning devices and known devices" width="620">

*The Devices page, with made-up devices.*

It is part of the "My" family of free utilities from [Michael Lines](https://michaellines.fyi/tools). Unlike most of the others, it is not a hosted web app: it runs on a Raspberry Pi of your own.

## Overview

- **Platform:** Raspberry Pi 4 with Raspberry Pi OS Lite (64-bit), used for nothing else, set up from a Mac
- **Decoys:** ten fake services, from file sharing to a NAS sign-in page, on one or more networks
- **Alerts:** by email, through your own mail account, with a daily check-in
- **Your log:** a web page on the Pi that only you can open, through SSH
- **Dependencies:** none beyond the system's own packages: Python's standard library and `nftables`
- **Device list:** if you turn it on, the honeypot also lists the devices on your networks and emails you about new ones
- **Usage count:** once a week it tells the author that one more honeypot is running, with only its version number and whether device scanning is on. You can turn it off: see [Usage count](#usage-count)

## Parts

| Part | Job |
|---|---|
| `decoy.py` | Fake FTP, SSH, Telnet, web login, secure web, file sharing, Remote Desktop, NAS login, Android debugging and VNC. Runs without privileges and with no network of its own. |
| `scanwatch.py` | Finds port scans, stealth ones included, in the firewall's list of attempts. |
| `signinwatch.py` | Notes every successful sign-in to the Pi's real SSH, from the system log. |
| `alerter.py` | Emails alerts, summaries, and a daily check-in. |
| `email_setup.py` | Asks for your email settings, tests them, and saves them. |
| `viewer.py` | Your web page, with the Clear log button. Reachable only through an SSH tunnel. |
| `devices.py` | Finds a device's name and network, for the emails. |
| `sweep.py` | Device scanning: finds the devices on your networks. Off until you turn it on. |
| `inventory.py` | The device list, and when to scan. |
| `devicepage.py` | The Devices page. |
| `muted.py` | The addresses whose alerts you stopped. |
| `counter.py` | The weekly usage count. Sends nothing while it is off. |
| `report.py` | Puts events into words, for the page and the emailed log. |

## What triggers an alert

| One address... | Result |
|---|---|
| connects to a decoy | "Decoy touched", within seconds |
| tries 5 or more different ports in an hour | "Port scan" |
| keeps going | One summary after 15 minutes, then further and further apart |
| tries fewer ports than that | Shown on the web page only |
| signs in to the Pi's real SSH, you included | "SSH sign-in", within seconds. The same user, address and key again within 10 minutes goes into one follow-up |

If you turn on device scanning, you also get "New device" when one appears, or "New or returning device" if it may be a phone, tablet or computer you already have. See "Device scanning".

"Decoy touched", "Port scan", "SSH sign-in" and the summaries say which device it was: your name for it, or its own if your gateway knows one, its IP and MAC address, its network, and whether it was in an earlier alert. Then comes what it did (for an SSH sign-in, only when), and what to do. They say if a sign-in was tried on a decoy, but never what was typed; that is on your web page.

You also get "Daily check-in" once a day after 4:00. Its subject says "all well" or how many things need attention, and those come first, with what to do. Below are the alerts, devices and SSH sign-ins since the last one, device scanning, the Pi's temperature, processor, memory and storage, its updates, and the honeypot's version number. **If it doesn't arrive, the Pi, its connection or email is down.**

## What it locks down

Installing also hardens the Pi. Uninstalling reverses all of this.

| Change | Effect on you |
|---|---|
| System updates install themselves daily, Raspberry Pi's own packages included | The Pi never restarts by itself. The daily check-in says when a restart is needed |
| The Pi may only look up names, keep time, get updates, send email and, unless you turn it off, send the weekly usage count | You cannot use it to reach your other devices or websites: `ping`, `curl`, `git` and `ssh` from the Pi are refused. Device scanning is the one exception, and only while you have it on: see that section. Signing in to it, and copying files to it, still work |
| Bluetooth, Wi-Fi, printing, NFS file sharing and mobile modems are off | It must be connected by cable |
| Network redirects are ignored, and kernel messages are hidden from ordinary accounts | `dmesg` needs `sudo` |

The installer checks that updates and mail servers can still be reached, and undoes everything if not.

## Before installing

- Raspberry Pi OS Lite 64-bit, connected by cable, where you already sign in with an SSH key.
- In your router, give the Pi a fixed address.
- Choose the network you will sign in from. `--admin` allows SSH from any address on it, and nowhere else. The commands here use `192.168.1.0/24`.
- To cover more than one network, first follow "More than one network" below.
- The Pi takes the decoy's name, so `raspberrypi.local` stops working. Use its address. The installer makes up a name, such as `Storage-4821`. To choose your own, add `--name` and up to 15 letters, digits or hyphens in install step 3.

## Install

These use `pi@192.168.1.50`. Change it, and `192.168.1.0/24`, if yours are different.

**1. Download it to your Mac.** This makes the folder `honeypot` in Downloads.

```
cd ~/Downloads
mkdir -p honeypot && curl -fsSL https://github.com/CyberAdvisor/MyHoneypot/archive/refs/heads/main.tar.gz | tar -xz --strip-components 1 -C honeypot
```

**2. Copy it to the Pi and check. This changes no settings.**

```
cd ~/Downloads
scp -r honeypot pi@192.168.1.50:
ssh -t pi@192.168.1.50 'cd honeypot && sudo ./install.sh --admin 192.168.1.0/24 --check'
```

If it says another firewall loads at startup, that one would erase the honeypot's rules. Turn it off, unless you need it, with the command shown, and check again.

**3. Install.** This covers the network the Pi is plugged into. For others too, see "More than one network".

```
cd ~/Downloads/honeypot
ssh -t pi@192.168.1.50 'cd honeypot && sudo ./install.sh --admin 192.168.1.0/24'
```

To install without the weekly usage count, add `--no-count` after `./install.sh`. See "Usage count".

**4. Confirm within 10 minutes**, without restarting the Pi, or everything is undone automatically. This proves you can still get in.

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo honeypot-confirm
```

**5. Get alerts by email.** First make an app password for the account that will send them. For iCloud: account.apple.com, Sign-In and Security, App-Specific Passwords. For Gmail: turn on 2-Step Verification, then myaccount.google.com/apppasswords. Then run this and answer its questions:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo honeypot-email
```

It sends a test message, and saves the settings only if that works. Run it again at any time to change them. Until then, alerts wait on the Pi.

Then follow `TESTS.md`.

## More than one network

The Pi can sit on several networks (VLANs) at once through its one cable, and offer its decoys on each. Without this, traffic from another network reaches it only through the gateway, if at all. IoT, number 20, is the example here; use your own numbers.

**1. Find each network's VLAN number.** It is in your router's network settings, usually called the VLAN ID. The network must hand out addresses (DHCP), as most do.

**2. Let the Pi's switch port carry them.** In the settings of the router or switch the Pi is plugged into, open the port the Pi uses. Keep the native VLAN as the Pi's present network, and allow the others as tagged VLANs.

**3. Install with `--vlan` once for each extra network.** Use this in place of install step 3, then confirm as usual. For two networks, write `--vlan 20 --vlan 30`.

```
cd ~/Downloads/honeypot
ssh -t pi@192.168.1.50 'cd honeypot && sudo ./install.sh --admin 192.168.1.0/24 --vlan 20'
```

If a network gives the Pi no address, the installer says which one and undoes everything.

**Already installed?** Follow "Installing a new version" below, with the `--vlan` options you want.

Your own SSH access doesn't change, and the Pi never passes traffic between the networks. If a Wi-Fi network has client isolation on, its devices cannot reach the Pi.

## Daily use

Open your web page: run this, leave it running, and go to http://localhost:8080

```
cd ~/Downloads/honeypot
ssh -N -L 8080:127.0.0.1:8080 -p 22022 pi@192.168.1.50
```

**Or run the "My Honeypot log" Apple Shortcut**, which does both. See the next section.

**Reading the page:** the version number is beside the heading. "Visits" has one row per visit, newest first. A visit ends after 30 minutes with no activity from that address, so one address can have several rows. "Recent events" lists each event with its own time. A MAC address shows as "not known" if none was noted in the hour before.

**Clear the log:** press "Clear log..." at the bottom of the page, then "Erase". The Pi emails you the whole log as a spreadsheet file, recorded passwords included, and then erases it. This takes up to a minute. If the email can't be sent, nothing is erased and the page says why; "Keep the log..." stops it. Settings and alerts are not affected. Each clearing sends its "Log cleared" email, which cannot be turned off.

**Settings** are in `/etc/honeypot/alert.json` on the Pi: the check-in hour (`check_in_hour`, 0 to 23) and `networks`, which holds your names for your networks, used in the emails: `{"main": "Home", "20": "IoT"}` names the network the Pi is plugged into, and VLAN 20. Afterwards run `sudo systemctl restart honeypot-alert`. For email settings, use `honeypot-email` instead.

**Stop alerts for a device you trust,** such as one with an app that keeps looking around your network. On the Devices page, press "Stop alerts..." beside it, or type its IP address under "Alerts stopped for". This works with device scanning off too.

- You are no longer emailed when that address touches a decoy or scans the Pi. Everything it does is still in the log. SSH sign-ins and new devices are always emailed.
- "Restart alerts" undoes it at once.
- Each change is emailed, so nobody can silence an address unnoticed. The daily check-in lists the addresses that are stopped, and leaves their visits out of its counts.
- It goes by IP address. Give the device a fixed one in your router, often called a DHCP reservation, or another device may get that address and go quiet instead. If device scanning sees that happen, the page says so in red.
- Addresses you once put in `ignore_sources` in the settings file show there too, and "Restart alerts" works on them.

**No email arriving?** Your web page says why, and what to do. Check your junk folder too.

**Storage is full.** The honeypot's own log stays small, so clearing it doesn't help. This removes downloaded update files and old system messages, then shows what is left under "Use%":

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 'sudo apt clean && sudo apt autoremove -y && sudo journalctl --vacuum-size=100M && df -h /'
```

If it is still 85% or more, something else you put on the Pi is filling it: delete that, or move to a larger card.

**Memory is full.** Restart the Pi:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo reboot
```

If the next check-in still says so, another program on the Pi is using it. The honeypot's own parts are each limited to 256 MB.

**"Out of memory" on the web page.** Making that page took more than 256 MB, usually because it was open many times at once. The honeypot is still watching. Close the other tabs, wait a minute, and open it again. If it keeps happening, restart the Pi as above.

**"Damaged log" email.** Something in one part's log could not be read, and was skipped. After a power cut or with full storage, this is normal. Otherwise someone may have broken into that part: unplug the Pi, and set it up again on a newly written memory card.

**A figure says "not available"?** The Pi did not provide it. Restart the Pi as above. If it is still missing the next day, that system or model doesn't offer it; the rest of the check-in is still right.

**Remove it**, including its history, and return SSH to port 22:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo /opt/honeypot/uninstall.sh
```

**Update the Pi's system** once a month. Updates install themselves, but some need a restart, and this shows any problem. It restarts the Pi:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 'sudo apt update && sudo apt full-upgrade -y && sudo reboot'
```

Wait 2 minutes, then run `./mac-test.sh pi@192.168.1.50` to check that everything came back.

## Device scanning

This lists the devices on the networks the Pi is on, and emails you when a new one appears. It works with any router. It is off until you turn it on.

**Turn it on:** open your web page and press "Turn on..." beside "Device scanning: off". Choose when to scan, and press "Turn on". The first scan takes up to 2 minutes, and you are emailed the list.

**When to scan:** every 15 minutes is best for prompt alerts. You can also choose every hour, or up to 12 set times a day. A device that comes and goes between two scans is missed. Change it under "Scan settings" on the Devices page.

**Scan at once:** press "Scan Now" beside its status, and reload the page after a minute. New devices are emailed as usual, and the next regular scan follows from this one.

A new device that tries the Pi's ports before a scan finds it is emailed as new at once. If it touches a decoy or scans the ports, you get that alert too.

**Turn it off:** press "Turn off..." beside its status. Your device list and names are kept.

**What it does:** the Pi sends one empty packet to every address on its networks, and notes which answer. The firewall is shut to these packets until you turn scanning on, and again when you turn it off. Even while on, it lets through only this one kind, no further than your local network. A careful intruder could notice the scans.

**Name your devices:** type a name beside a new device if you like, and press "Add to Known Devices". "Change Name" changes it later. Alerts use your name for it, which stays with the device when its IP address changes. "Known" is only your note: a known device that touches a decoy still alerts, because it may have been taken over.

**Phones that look new again:** a device is recognized by its MAC address, never by its name, which can be faked. Phones, tablets and computers can change that address, and the Pi can't tell whether they are new. It lists them under "New or returning devices". To link one to the device you know, press "It is one of my known devices..." beside it, choose it, and press "This is the same device". To stop it, set the address to stay the same on your home network:

- iPhone or iPad: Settings, Wi-Fi, the (i) beside your network, Private Wi-Fi Address, Fixed.
- Mac: System Settings, Wi-Fi, Details beside your network, Private Wi-Fi Address, Fixed.
- Android: nothing to change. It normally keeps the same address on each network.
- Windows: Settings, Network & internet, Wi-Fi, your network's properties, Random hardware addresses: On, not Change daily.

The device may show up there once more after you change this. Then assign it a fixed IP address in your router, often called a DHCP reservation, so it always has the same one in your alerts. On its own that is not enough, because the router ties it to the MAC address. A private address you gave no name is dropped from the list after 30 days unseen.

**Remove a device:** press "Remove..." beside it, then "Remove". It leaves the list with your name for it and its earlier addresses, and any alerts you stopped for it restart. The log keeps what it did. If it is still on your network, the next scan lists it as new and you are emailed; to keep it away, block it in your router.

**Added a phone as new, but it is one you already had?** Press "Remove..." beside the new entry, then "Remove". While the phone is on your Wi-Fi, press "Scan Now", and reload the page after a minute. Then press "It is one of my known devices..." beside it, as above.

**The honeypot itself** is outlined among your known devices, with its IP and MAC addresses, even while scanning is off. It is never reported as a new device.

**To rename the honeypot,** follow "Installing a new version" below, and add `--name` and the new name after `./update.sh` in step 2. This is the name other devices see and the decoys use, so the page cannot change it. Your settings and device list are kept, but the history is cleared.

**A device is missing?** It may be asleep or off. Guest Wi-Fi often hides its devices from each other, and so from the Pi. Devices behind some Wi-Fi extenders share the extender's MAC address, and show as one device with several addresses. Networks the Pi has not joined are not scanned: see "More than one network".

**It says no device answered, or the firewall did not open.** Check the Pi's cable, then restart the Pi:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 sudo reboot
```

If only one VLAN is named, check that the Pi's switch port still carries it, as in "More than one network".

**The device list is full.** It holds 1,000. This is unusual at home, and can mean that something is inventing addresses. This erases the list, but not your names, and the next scan starts it again:

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 'sudo systemctl stop honeypot-inventory && sudo rm /var/lib/honeypot/inventory/devices.json && sudo systemctl start honeypot-inventory'
```

"Clear log" and installing a new version both keep the device list. Removing the honeypot erases it.

## Usage count

This is only used to see how many honeypots are in use. No private data is collected: nothing about your internal network, and not your IP address. Each honeypot asks for one web address a week. For version 1.3.1 it is one of these:

- `https://mhp-count.goatcounter.com/count?p=/active/1.3.1/scanning-on` if device scanning is on
- `https://mhp-count.goatcounter.com/count?p=/active/1.3.1/scanning-off` if it is off

**What it says:** the version number, whether device scanning is on, and that a program on Linux is asking, which is the same for every Pi. There is no name, number or code that tells your honeypot from another, and nothing about your network, devices or alerts. GoatCounter, the service that counts, is reached from your internet (IP) address, as any website is, but says it does not store that. It may add one to the total for your country. See [GoatCounter's privacy policy](https://www.goatcounter.com/help/privacy).

**Turn it off:** on your web page, press "Turn off..." beside "Usage count: on". Or add `--no-count` when you install or update. Nothing is sent while it is off, and the firewall is shut to it. The honeypot works the same either way.

**When:** the first is sent a day after you install, update or turn it on, so there is time to say no. If a request fails, that week is skipped. It is on unless you turn it off, and a new version keeps your choice.

## The Apple Shortcut

"My Honeypot log" connects to the Pi and opens your web page in one click, on a Mac. The connection closes itself after 30 minutes; run it again if the page stops refreshing. If something is wrong, it says what, and what to do. Each run signs in to the Pi, so it sends an "SSH sign-in" email.

To make it, or make it again on another Mac:

**1. Check that the Mac's SSH key is on the Pi.** In that Mac's Terminal:

```
cd ~
ssh -p 22022 pi@192.168.1.50 echo Key works
```

Type `yes` if asked to trust the Pi. If it says `Key works`, go to step 2. If it says `Permission denied`, show the Mac's key, making one first if it has none:

```
cd ~
[ -f .ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N "" -f .ssh/id_ed25519; cat .ssh/id_ed25519.pub
```

Then, on a computer that can already sign in to the Pi, run this with that line in place of `PASTE-KEY-HERE`:

```
cd ~
ssh -p 22022 pi@192.168.1.50 "printf '\n%s\n' 'PASTE-KEY-HERE' >> ~/.ssh/authorized_keys"
```

**2. Allow scripts.** In the Shortcuts app: Shortcuts menu, Settings, Advanced, turn on Allow Running Scripts.

**3. Make the shortcut.** Click +, name it `My Honeypot log`, and add the action Run Shell Script (not "Over SSH"). Leave Shell as `zsh`, and replace everything in its script box with this. If your Pi is different, change the address in both places.

```
page=http://localhost:8080
up() { curl -s -m 5 "$page" | grep -q "<h1>My Honeypot</h1>"; }
if ! up; then
  error=$(mktemp)
  ssh -f -p 22022 -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o ExitOnForwardFailure=yes -L 127.0.0.1:8080:127.0.0.1:8080 pi@192.168.1.50 sleep 1800 </dev/null >/dev/null 2>"$error"
  if ! up; then
    case "$(cat "$error")" in
      *"Permission denied"*) why="The Pi refused this Mac. Its SSH key is not on the Pi, or needs a passphrase." ;;
      *"already in use"*) why="Another program on this Mac is using port 8080. Quit it and try again." ;;
      *"IDENTIFICATION HAS CHANGED"*) why="The Pi has a new identity. If you did not reinstall its system, unplug it. If you did, run in Terminal: ssh-keygen -R '[192.168.1.50]:22022'" ;;
      "") why="The Pi answered, but its log page did not. Restart the Pi, wait 2 minutes and try again." ;;
      *) why="The Pi did not answer. Check that it is on, its cable is in, and this Mac is on your main network, not IoT." ;;
    esac
    osascript -e "on run a" -e "display alert \"My Honeypot log\" message (item 1 of a)" -e "end run" "$why" >/dev/null
    exit 0
  fi
fi
open "$page"
```

**4. Run it** with the ▶ button, and allow anything macOS asks. Your browser should open the page.

**5. Keep it handy.** In the shortcut's details (ⓘ), turn on Pin in Menu Bar, or choose File, Add to Dock.

A Mac whose key has a passphrase is refused, because the shortcut cannot ask for it.

## Installing a new version

This keeps your settings, device list, device names and stopped alerts. It clears the history and gives the Pi a new name. To keep the old one, add `--name` and that name after `./update.sh` in step 2.

**1. Download the new version, as in install step 1, and copy it to the Pi.**

```
cd ~/Downloads/honeypot
scp -P 22022 -r ./* pi@192.168.1.50:honeypot/
```

**2. Replace the old one.** Use the same `--vlan` options as before, or leave them out if you have only one network.

```
cd ~/Downloads/honeypot
ssh -t -p 22022 pi@192.168.1.50 'cd honeypot && sudo ./update.sh --admin 192.168.1.0/24 --vlan 20'
```

The last line should be `Settings and device list kept.` If it isn't, the reason is shown. Your settings are safe on the Pi: put the problem right, then run the same command again. If SSH is back on port 22 by then, leave out `-p 22022`.

While it runs, for a few minutes, the old version is gone: no firewall, decoys or alerts, and SSH is back on port 22 with the settings it had before. So don't leave it half done.

**3. Confirm within 10 minutes**, as in "Install", then run `./mac-test.sh pi@192.168.1.50`.

## Limits

- Any device on the `--admin` network can reach your real SSH port, though it needs your key to get in. You are emailed about every sign-in that succeeds, but failed attempts from there are not recorded.
- Someone who signs in and can also use `sudo` could switch the honeypot off. The "SSH sign-in" email should already have gone, and the daily check-in would stop.
- It sees only what reaches the Pi, not a scan aimed solely at another device.
- A scan slower than 5 ports an hour doesn't alert unless it connects to a decoy.
- Stealth scans can carry a false source address. Those alerts say "unconfirmed source".
- An attacker who keeps changing addresses can stay under the 5-port limit.
- Scans of high ports (32768 and up) count only if they start a normal connection. Late replies to the Pi's own traffic would otherwise look like scans.
- After "Clear log", a device already seen in the past hour is listed again only when it does something new, and its MAC may show as "not known" for up to an hour.
- Automatic updates cover Debian's and Raspberry Pi's packages for the installed version of the system. Moving to a new major version is not automatic.
- This code is public, so someone who knows it could recognize how the decoys answer. The name differs on every Pi, so it does not give yours away. Keep it to yourself.
- The decoys are shallow. File sharing and Remote Desktop in particular only answer the first message, or none.
- FTP, Telnet, the web login (port 80) and the NAS login (port 5000) record usernames and passwords. Remote Desktop sometimes gives a username. The fake SSH, secure web (port 443), file sharing, Android debugging (port 5555) and VNC give neither.
- Those are stored as typed, so a real password entered by mistake is kept until the history is removed. They appear only on your web page, in the Pi's files, and in the log that "Clear log" emails you, never in alerts.
- A device on a network the Pi has not joined shows the gateway's MAC, marked "(gateway's)". Phones often use a private, made-up MAC, and any MAC can be faked.
- The Pi's own MAC still shows a careful attacker that it is a Raspberry Pi.
- Your router may show the Pi's old name until it reconnects, or for good if you typed one in there.
- The Pi stores your app password, readable only by the alerter and an administrator of the Pi. It may also let its holder read that account's mail. If the Pi is ever broken into, cancel it with your email provider.
- Alert emails hold the time, the device's name, IP and MAC address, its network, and what was touched. An intruder can choose an innocent-looking name.
- To find a device's name, the Pi asks your gateway, or whichever name server your network uses. Some don't know any; the emails then say "name not known".
- Device scanning finds IPv4 devices on the Pi's own networks only, and at most 1,024 addresses around the Pi on a very large one. The page says so.
- Someone who copies the MAC address of a device on your list is taken for it.
- Someone who takes the IP address of a device whose alerts you stopped causes no decoy or scan emails. They are still in the log.
- The usage count looks up and contacts `mhp-count.goatcounter.com` once a week. Someone who can watch your network's traffic, and knows this code, could tell from it that you have a honeypot. Turn it off if that matters to you.
- The device list is kept on the Pi, and shows which devices you own and when they were online.
- The Pi should run nothing else. The firewall blocks everything but the decoys and your SSH.

## Tests of the code

GitHub Actions runs these tests on Ubuntu for pushes to `main` and pull requests. They use temporary state and simulated devices. The workflow does not connect to or update a Raspberry Pi.

`python3 -m unittest discover tests`

## Getting help

- Questions, tips and ideas: [r/My_Honeypot](https://www.reddit.com/r/My_Honeypot/) on Reddit.
- Found a bug? [Open an issue](https://github.com/CyberAdvisor/MyHoneypot/issues) and say which version you have; it is at the top of the log page.
- Before posting an email, log or screenshot, hide addresses, device names, usernames and passwords.

## Disclaimer

Provided "as is", without warranty of any kind. My Honeypot changes the Pi's firewall and SSH settings, and stores whatever is typed into its decoys. Use it only on networks you own or have permission to monitor. See [DISCLAIMER.md](DISCLAIMER.md).

## License

See [LICENSE](LICENSE).
