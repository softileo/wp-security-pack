# WP Security Pack — Free WordPress Security Plugin

**Proudly developed by [Softileo](https://softileo.com)** · Free and open source (GPL).

Firewall (WAF), malware scanner, two-factor login (2FA), brute-force protection, REST API security, vulnerability checks and email reports in one WordPress plugin.

## [⬇ Download the latest version (ZIP)](https://github.com/softileo/wp-security-pack/releases/latest/download/wp-security-pack.zip)

Then in WordPress: **Plugins → Add New → Upload Plugin → Activate**.

> **New release:** 4.0.0 is tested with automated stand-alone tests, not yet across live hosting setups. Back up first, try it on a staging site, and [report any problem](https://github.com/softileo/wp-security-pack/issues).

![Dashboard](docs/screenshots/dashboard.png)

*Screenshots show the plugin screens with sample data.*

| Malware scanner | Firewall |
|---|---|
| ![Scanner](docs/screenshots/scanner.png) | ![Firewall](docs/screenshots/firewall.png) |
| **Login security** | **API security** |
| ![Login](docs/screenshots/login.png) | ![API](docs/screenshots/api-security.png) |
| **Vulnerability check** | **Email alerts & settings** |
| ![Vulnerabilities](docs/screenshots/vulns.png) | ![Settings](docs/screenshots/settings.png) |

## Features

| Area | What you get |
|---|---|
| Firewall | Blocks SQL injection, XSS, path traversal and code injection. Block or log-only mode, temporary bans, allow and block lists, excluded paths |
| Malware scanner | Resumable full-site scan, official WordPress.org checksum verification, one-click restore of modified files, quarantine |
| Login security | Lockout after failed attempts, TOTP two-factor with backup codes, generic login errors, new-IP alerts |
| API security | Smart or Strict mode, hashed API keys with read or read/write scope. Signed-in users (Elementor, block editor) always pass |
| Vulnerability check | Outdated, closed and abandoned software, exposed backups, weak configuration, security score, optional WPScan matching |
| Integrity monitor | Database, scheduled tasks, new administrators, must-use plugins and drop-ins |
| Hardening | File editor lock, XML-RPC, username harvesting, security headers, HSTS |
| Email | Choose each alert, set recipients, daily/weekly/monthly reports, CSV export |

## Install

1. [Download the ZIP](https://github.com/softileo/wp-security-pack/releases/latest/download/wp-security-pack.zip).
2. WordPress admin → **Plugins → Add New → Upload Plugin**, then activate.
3. Open **Security Pack → Dashboard** and click **Run full check**.
4. Run a scan under **Malware Scanner**, then set up 2FA under **Users → Two-Factor Auth**.

Requires WordPress 5.8+ and PHP 7.4+.

## Hire Softileo

Site hacked, or need help hardening it? Softileo does malware cleanup, server and WordPress hardening, web app development, DevOps, AI automation and digital marketing.

**[Book a free consultation](https://softileo.com/consultation)** · [softileo.com](https://softileo.com) · hello@softileo.com · +1 (725) 228-9346

## Locked out?

Add one line to `wp-config.php`, fix the setting, then remove the line:

```php
define( 'MWS_SAFE_MODE', true );    // turns off firewall, bans, lockout, 2FA and API gate
define( 'MWS_DISABLE_2FA', true );  // turns off two-factor only
```

With WP-CLI:

```bash
wp mws unblock 203.0.113.10
wp mws 2fa-reset admin
wp mws disarm
wp mws scan
```

## Limits

No plugin can make a site impossible to hack. WP Security Pack runs inside WordPress, so it cannot stop an attacker who already controls the server, and it cannot see requests that never reach WordPress. Keep software updated and keep off-site backups. On Nginx, add your own rule to stop PHP running in `wp-content/uploads`:

```nginx
location ~* /wp-content/uploads/.*\.(php\d?|phtml|phar)$ { deny all; }
```

## External services

| Service | When | What is sent |
|---|---|---|
| api.wordpress.org, downloads.wordpress.org, *.svn.wordpress.org | Scans, checks, restores | WordPress and plugin names and versions |
| wpscan.com | Only if you add an API token | Plugin names |

No usage tracking.

## Development

```bash
php tests/run.php        # stand-alone tests, no WordPress needed
find . -name '*.php' -exec php -l {} \;
```

## Credits and licence

GPL-2.0-or-later. QR codes by [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) (MIT, Kazuhiko Arase).

**Proudly developed by [Softileo](https://softileo.com)**
