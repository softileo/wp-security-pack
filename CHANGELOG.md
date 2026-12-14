# Changelog

## 4.0.0

### Fixed
- Turning on API protection no longer breaks Elementor or the block editor.
- The firewall no longer blocks every request containing `'` or `#` (this included passwords at login).
- The scanner no longer skips Elementor, WooCommerce and other popular plugin folders.
- Forwarding headers can no longer be spoofed to evade bans or ban someone else.
- Turning the firewall off no longer makes it impossible to turn back on.
- Dismissed findings are remembered between scans.
- "Gecko" in normal browser code is no longer reported as a web shell.
- Quarantine now refuses paths outside WordPress and files that would break the site.

### Added
- New interface, security score and Softileo banner.
- Two-factor login with backup codes.
- Resumable scanning, checksum verification and restore of official files.
- Vulnerability check, activity log, email preferences and reports, WP-CLI commands, safe mode.

### Changed
- API keys are stored hashed. An existing key keeps working, but `?api_key=` in the URL is off by default.
- Bans are temporary. Permanent entries from 3.x stay in the block list; review it after upgrading.
