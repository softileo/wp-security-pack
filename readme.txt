=== WP Security Pack ===
Contributors: softileo
Tags: security, firewall, malware scanner, two-factor authentication, login security
Requires at least: 5.8
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 4.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Firewall, malware scanner, two-factor login, API protection and vulnerability checks. Developed by Softileo.

== Description ==

* Request firewall with block and log-only modes
* Malware scanner with WordPress.org checksum verification and quarantine
* Two-factor login, lockouts and login alerts
* REST API protection that keeps Elementor and the block editor working
* Vulnerability and configuration checks with a security score
* Email alerts and scheduled reports

No plugin can guarantee a site will never be hacked. Keep backups and keep software updated.

== External services ==

The plugin contacts WordPress.org (api.wordpress.org, downloads.wordpress.org, core.svn.wordpress.org, plugins.svn.wordpress.org) to verify and restore files and check plugin status. Plugin names and versions are sent. See https://wordpress.org/about/privacy/

If you add a WPScan API token, installed plugin names are sent to wpscan.com. Terms: https://wpscan.com/terms/ Privacy: https://automattic.com/privacy/

== Installation ==

1. Upload the plugin ZIP under Plugins > Add New and activate it.
2. Open Security Pack > Dashboard.

== Frequently Asked Questions ==

= I am locked out =

Add `define( 'MWS_SAFE_MODE', true );` to wp-config.php.

== Changelog ==

= 4.0.0 =
* See CHANGELOG.md.
