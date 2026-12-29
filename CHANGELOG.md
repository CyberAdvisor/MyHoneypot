# Changelog

All notable changes to My Honeypot are documented here.

---

## [1.3.1] — 2026-12-29

### Fixed
- Each part of the honeypot is limited to 256 MB of memory, as the README says. Until now Raspberry Pi OS ignored that limit, because it starts with that kind switched off. Nothing had gone wrong, but a fault in one part could have used up all of the Pi's memory.

### Changed
- If the web page runs out of memory, it says so and what to do.

## [1.3.0] — 2026-12-29

### Added
- "Remove..." on the Devices page takes a device off the list, with your name for it and its earlier addresses. Any alerts you stopped for it restart. The log is not changed, and a device that is still on your network comes back as new, with an email.
- This also undoes adding a phone as a new device when it was one you already had: remove it, scan again, and link it.

## [1.2.0] — 2026-12-28

### Added
- "Stop alerts..." on the Devices page stops the decoy and scan emails for a device you trust, and "Restart alerts" brings them back. Everything is still in the log, and SSH sign-ins and new devices are always emailed. Before, this took editing `ignore_sources` in a file on the Pi. Addresses already there still count, and show on the page.
- Each change is emailed, and the daily check-in lists the addresses that are stopped.

### Changed
- The short emails (More SSH sign-ins, Part stopped, Recovered, Scan flood, Many alerts and Log cleared) now say what to do, in the same layout as the other alerts.
- "More SSH sign-ins" shows the device's details, and no longer the account and key, like the first sign-in email. Both are still on the web page.
- Emails call each part by the name on the web page, such as "Scan detection".

## [1.1.1] — 2026-12-28

From a security review of version 1.1.0.

### Fixed
- A new device that tried the Pi's ports before a scan found it could join the device list without a "new device" email. Now every new device is emailed.

### Security
- Anything in a log that is not a proper event is skipped, and you are emailed about it. Before, a decoy that had been broken into could stop all alerts this way.
- The decoys can no longer read the device list, the settings from your web page, or the logs of the other parts.
- The "Scan flood" email also comes when invented MAC addresses fill the firewall's list of them.
- The installer stops if another firewall would load at startup and erase the honeypot's.

### Changed
- The README says what is off while an update runs.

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
