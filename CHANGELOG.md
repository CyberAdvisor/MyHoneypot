# Changelog

All notable changes to My Honeypot are documented here.

---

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
