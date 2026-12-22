=== Kumaro Shield ===
Contributors: kumaro, prageethmk
Requires at least: 6.7
Requires PHP: 8.3
Tested up to: 7.2
Stable tag: 1.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html
Text Domain: kumaro-shield

WordPress security with login protection, integrity scanning, security monitoring and configurable hardening controls.

== Description ==

Kumaro Shield — WordPress Security, Monitoring & Hardening.

Kumaro Shield protects logins, watches requests for suspicious behavior, scans site files for integrity differences and suspicious content, and guides safe hardening changes with verification and rollback. It is privacy-conscious by design: detection data stays on your site, and nothing is transmitted except public checksum lookups during scans.

What Kumaro Shield does:

* Login protection with temporary lockouts that escalate for repeat offenders.
* Trusted-proxy support so lockouts attribute attackers correctly behind CDNs and proxies.
* Filesystem and integrity scanning: on-demand scans compare WordPress core and supported plugin files against official WordPress.org checksums. Components without an official reference are reported as unsupported rather than guessed.
* Suspicious-file detection: signature patterns, heuristic indicators, and suspicious file placement (such as executable files in uploads) are recorded as reviewable findings.
* Request monitoring and abuse diagnostics: suspicious requests and abusive behavior patterns are observed and recorded with human-readable explanations.
* Security hardening: a posture dashboard plus guided one-click fixes for supported controls, every change journaled, verified, and reversible.
* Security activity: one chronological view of monitoring, abuse, and scan events.
* Recovery safeguards: incomplete changes are analyzed, and recorded review and tracking history stays readable.

Request monitoring, not blocking: Kumaro Shield observes and records suspicious requests but does not block them. No firewall enforcement is active. Login protection enforces temporary lockouts, and hardening applies only changes you approve. Findings describe evidence — integrity differences, suspicious patterns, indicators — and never claim confirmed malware on their own.

What Kumaro Shield does not do: vulnerability-feed protection, automated malware removal or cleanup, two-factor authentication, and CAPTCHA are not included.

== Installation ==

1. In WordPress administration, open Plugins > Add New Plugin and search for “Kumaro Shield”.
2. Install and activate the plugin.
3. Open Settings > Kumaro Shield to review protection status, start a scan, and apply guided hardening.

Requirements: WordPress 6.7 or newer and PHP 8.3 or newer. The plugin suspends itself on unsupported environments rather than running in a degraded state.

Alternatively, install from a release ZIP via Plugins > Add New Plugin > Upload Plugin. Never run Composer or install development dependencies on a production site.

== Frequently Asked Questions ==

= Does Kumaro Shield block attacks? =

No. This release monitors and records: login protection enforces temporary lockouts, while request monitoring and abuse detection observe without blocking. The Security activity screen always states this monitor-only status.

= How do scans work? =

Open Settings > Kumaro Shield and choose Start scan. The scan examines site files in small bounded batches that continue automatically, so shared hosting stays responsive. Progress, coverage notes, and any degraded conditions are shown on the same screen. Findings appear with their evidence family, severity, and confidence; each can be acknowledged with a review note.

= What data leaves my site? =

Only public checksum lookups during scans: WordPress core version and locale, and plugin/theme slugs and versions, sent to api.wordpress.org and downloads.wordpress.org so the correct official checksums can be returned. Requests carry a minimal product user agent and no site URL, user data, credentials, hashes, or file inventory. The plugin performs no telemetry.

= How long is security data kept? =

Security events are pruned after 60 days and hardening journals after 180 days by a daily scheduled task. Scan findings, scan runs, review decisions, and remediation cases are preserved for forensic reference and are not pruned automatically. Uninstalling preserves all plugin data; no cleanup runs without the site owner's explicit action.

= What should I do if activation is rejected? =

Verify the host meets the declared PHP and WordPress minimums. Upgrade the environment through its normal change process rather than weakening the plugin's compatibility guard.

== Privacy ==

Kumaro Shield stores security data locally in your WordPress database: authentication events, request-monitoring and abuse-detection events, scan runs and findings, hardening journals, and review and tracking history. Sensitive values are redacted before storage, abusive sources are keyed pseudonymously, and no visitor identities are kept.

During scans, the plugin requests public checksum data from api.wordpress.org and downloads.wordpress.org (core version and locale; component slugs and versions). No site URL, user data, credentials, or inventory is transmitted. The plugin performs no telemetry and shares nothing with third parties.

Security events are deleted automatically after 60 days; hardening journals after 180 days. Findings, scan runs, review decisions, remediation cases, and abuse counters are preserved until the site owner removes them. Uninstalling the plugin preserves all stored data.

== Changelog ==

= 1.1.0 =
* On-demand filesystem and integrity scanning with findings review.
* Unified security activity view for request monitoring, abuse detection, and scan events.
* Recovery review and case tracking actions moved to the future Pro add-on; recorded history stays readable in Free.
* Monitor-only status stated across the interface; findings labeled by evidence, never as confirmed malware.

= 1.0.0 =
* First stable release: account protection with lockout, request monitoring, abuse diagnostics, guided hardening pilot, and security-event workflows.
* Vulnerability-feed protection is deferred and is not active in this release.

= 0.1.0 =
* Internal development candidate. Not an approved distribution.
