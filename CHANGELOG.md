# Changelog

All notable changes to My Honeypot are documented here.

---

## [1.1.0] — 2026-12-28

### Added
- Device scanning, off until you turn it on: a Devices page lists the devices on the Pi's networks, and you are emailed when a new one appears. You choose when it scans, or press Scan Now, name the devices you know, and can link a phone that changed its address to the one you know. It works with any router. The honeypot's own addresses are shown too.
- The firewall stays shut to device scanning until you turn it on, and shuts again when you turn it off.
- Alerts say whether the device is on your list, with your name for it and its maker.
- The daily check-in reports device scanning, and what to do if it has a problem.
- `update.sh` installs a new version and keeps your settings, device list and device names.
- A weekly usage count, so that the author can see how many honeypots are in use. It sends the version number and whether device scanning is on, and nothing else, starting a day after you install or update. Turn it off on the web page, or install with `--no-count`. The firewall is shut to it while it is off.

### Changed
- Alerts say to find an unknown device "in your router", whatever its make.

## [1.0.1] — 2026-12-27

### Changed
- The "SSH sign-in" email no longer has a "What it did" section, because signing in is all it reports. It still says when. The account and key are still on the web page.

## [1.0.0] — 2026-12-27

First public version.

### Added
- Ten decoys: FTP, SSH, Telnet, web login, secure web, file sharing, Remote Desktop, NAS login, Android debugging and VNC.
- Port scan detection, stealth and UDP scans included, on one or more networks.
- Email alerts that say which device it was, what it did and what to do, with summaries instead of repeats, and an alert for every sign-in to the Pi's real SSH.
- A daily check-in with the alerts since the last one, the Pi's temperature, processor, memory, storage and updates, and what to do about any problem.
- A web page with the log, reachable only through SSH, and a Clear log button that emails the log before erasing it.
- An installer that checks everything first and undoes itself if it fails or isn't confirmed, and an uninstaller.
