=== NFP Login Guard ===
Contributors: nfpsmart
Tags: security, firewall, malware scanner, hide login, limit login attempts
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 2.1.6
License: GPLv2 or later

Firewall, malware scanner with public signatures, hidden login address, failed-login limit, unknown-administrator blocking, file integrity monitor, quarantine and a security log.

== Description ==

* **Web application firewall** – blocks SQL injection, XSS, path traversal, code and command injection, PHP object injection, dangerous uploads, PHP running inside uploads, scans for secret files and known attack tools. Runs before WordPress through auto_prepend_file (keeps an existing Wordfence loader working), with rate limiting, automatic blocking of repeat attackers and 404 floods, IP blocklist, Cloudflare country blocking, a learning mode and one-click exceptions. Administrators are never blocked by the rules.
* **Known-malware signatures** – file hashes and code patterns from Linux Malware Detect (R-fx Networks, GPLv2), updated weekly and verified by SHA-256; manual upload for hosts without outgoing connections.
* **Hidden login** – wp-login.php and wp-admin return 404 (or redirect home) for visitors; login lives at a secret slug. Password reset, logout and protected-post links keep working.
* **Failed-login limit** – per-IP lockout, longer lockout for repeat offenders, IP/CIDR whitelist, proxy/Cloudflare aware.
* **Administrator guard** – only approved users may hold administrator-level capabilities. Any other admin (created through a vulnerable plugin, promoted, or inserted straight into the database) loses its rights at once, is demoted to Subscriber, gets a random password and is logged out. Approve & restore with one click.
* **Hardening** – XML-RPC off, ?author= scans / REST users endpoint / users sitemap / oEmbed author hidden, one generic login error.
* **File monitor** – WordPress core vs. official checksums, wordpress.org plugins vs. official checksums, wp-content vs. a local baseline, any PHP file in uploads. Plugin/theme updates are accepted automatically.
* **Malware patterns** – every PHP file is checked for common webshell, backdoor and injection patterns, including files already in the baseline.
* **Quarantine & repair** – move a suspicious file into a locked folder (restorable), view its code with suspicious lines highlighted, replace a modified core file with the official copy (verified by checksum).
* **AI second opinion (optional, off by default)** – send a flagged file to Anthropic Claude, OpenAI or any OpenAI-compatible API with your own key and see a verdict and explanation next to the file.
* **Security log & alerts** – logins, lockouts, users, roles, plugins, themes, code-editor edits, critical options; e-mail alerts and admin notices; CSV export.
* Persian (fa_IR) translation included; Vazirmatn font bundled (SIL Open Font License, see assets/fonts/OFL.txt).

== Installation ==

1. Upload the zip in Plugins > Add New > Upload, then activate it **while logged in as your own administrator account** — that account becomes the first approved admin.
2. Write down the new login address shown at the top of the screen (it is also e-mailed).
3. Open Login Guard > Administrators. Approve the admins you know; block the rest.
4. Open Login Guard > File monitor and click "Scan now".

== Emergency switches (wp-config.php) ==

    define( 'NFP_LG_DISABLE_LOGIN_URL', true );    // login at wp-login.php again
    define( 'NFP_LG_DISABLE_ADMIN_GUARD', true );  // stop the administrator guard
    define( 'NFP_LG_ALLOWED_ADMINS', '1,5' );      // fix approved admin IDs in code

Or rename the plugin folder over FTP.

== External services ==

This plugin connects to these services. Nothing personal about visitors is sent.

* **api.wordpress.org** – official WordPress core checksums, during file scans. [Terms](https://wordpress.org/about/privacy/)
* **downloads.wordpress.org** – official checksums of plugins hosted on wordpress.org, during file scans (plugin slug and version are sent).
* **core.svn.wordpress.org** – the official copy of a core file, only when you click "Restore official".
* **cdn.rfxn.com** – Linux Malware Detect signature pack (maldet.sigs.ver, maldet-sigpack.tgz and its .sha256), weekly and when you click "Update signatures now". Nothing about your site is sent. You can switch automatic updates off and upload the pack yourself. [Project](https://www.rfxn.com/projects/linux-malware-detect/)
* **AI analysis (optional, off by default)** – only after you enable it, accept the notice and enter your own API key. When you click "Analyse with AI", the content of that file (with values that look like passwords or keys masked; wp-config.php is never sent), its path and the scan findings are sent to the provider you chose:
  * Anthropic – api.anthropic.com – [Terms](https://www.anthropic.com/legal/commercial-terms), [Privacy](https://www.anthropic.com/legal/privacy)
  * OpenAI – api.openai.com – [Terms](https://openai.com/policies/terms-of-use), [Privacy](https://openai.com/policies/privacy-policy)
  * Any OpenAI-compatible address you enter yourself – that provider's terms apply.

== Firewall setup ==

1. Login Guard > Firewall: the firewall starts in **Learning** mode (logs, blocks nothing).
2. Click "Install the firewall loader". On Apache it adds lines to .htaccess, on PHP-FPM/LiteSpeed to .user.ini. PHP can take up to 5 minutes to notice.
3. Use the site normally for a few days, check "Recent firewall events", click "Allow" on anything legitimate, then switch to **Protect**.

On nginx without .user.ini support, add the line shown on the Firewall tab to php.ini or your host's PHP settings.
A small loader file, nfp-lg-waf.php, stays in the site root after uninstalling (PHP may still have it cached for a few minutes); it does nothing without the plugin and can be deleted later.

== Notes ==

* Single-site only for the hidden login (multisite: the other modules work).
* If the site is behind Cloudflare or a reverse proxy, set "Read the visitor IP from" accordingly.
* Author archive pages are redirected to the home page for visitors while "Hide usernames" is on.

== Changelog ==

= 2.1.6 =
* "New plugin or theme installed" alert: no longer raised when an uploaded zip is refused because the folder exists, or when "Replace current with uploaded" updates an existing plugin; the alert now names the plugin.

= 2.1.5 =
* Checkboxes and bulk actions (trust, AI analysis, quarantine) in the scan table.
* The core count in "Checks" ignores files already quarantined or removed; missing core files are listed with a restore button.

= 2.1.4 =
* New scan filter "AI: clean ≥95%" with a button to trust those files in one go. Only new/changed files with no signature or pattern match qualify; each file is logged.

= 2.1.3 =
* This plugin's own files are checked against a checksum list shipped with each release, so updating the plugin no longer fills the scan with "new since baseline".
* New "Trust" button for a single new or changed file.
* Empty files and host error logs in wp-content are no longer reported; files already removed or quarantined drop off the list.

= 2.1.2 =
* Checks that the firewall engine really runs in the selected mode and warns if its settings file cannot be written.

= 2.1.1 =
* Empty files (e.g. 0-byte index.php in uploads) are no longer reported as code.
* Removed plugin/theme folders are shown as one expandable line.
* The "Core & plugins" filter uses a different URL value, as some hosts block that link with a 410 error.

= 2.1.0 =
* New admin design: Dashboard with security score and recommended actions, Scan & malware, Firewall, Users & login, Logs, and one Settings page with every setting and a single Save button.
* Turn off the WordPress code editor from the settings (no wp-config.php edit).
* Weekly summary e-mail (opt-in).
* Export and import settings between sites (secrets, login address and administrator list are not included).
* Persian font (Vazirmatn, SIL OFL) bundled locally — no requests to Google Fonts.
* The plugin's own firewall loader is no longer reported as an unknown file.

= 2.0.0 =
* Web application firewall (auto_prepend_file or plugin mode), learning mode, exceptions, rate limiting, automatic blocking, 404-flood blocking, IP and country blocklists, Wordfence loader chaining.
* Known-malware signatures from Linux Malware Detect: weekly updates with SHA-256 check, manual upload, fast anchor-indexed matching, resumable first scan.
* Overview shows firewall and signature status.

= 1.1.0 =
* Full malware-pattern scan of every PHP file.
* Quarantine with restore and permanent delete; code viewer with highlighted lines.
* Restore modified core files from the official copy, verified by checksum.
* Optional AI analysis: Anthropic, OpenAI or any OpenAI-compatible API, own key, opt-in.
* Less scan noise: host error_log files ignored, Wordfence's wordfence-waf.php recognised, removed plugin/theme folders shown as one line.

= 1.0.0 =
* First release.
