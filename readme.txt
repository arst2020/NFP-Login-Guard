=== NFP Login Guard ===
Contributors: nfpsmart
Tags: security, login, hide login, limit login attempts, admin protection
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later

Hidden login address, failed-login limit, unknown-administrator blocking, XML-RPC and user-enumeration hardening, file integrity monitor and a security log.

== Description ==

* **Hidden login** – wp-login.php and wp-admin return 404 (or redirect home) for visitors; login lives at a secret slug. Password reset, logout and protected-post links keep working.
* **Failed-login limit** – per-IP lockout, longer lockout for repeat offenders, IP/CIDR whitelist, proxy/Cloudflare aware.
* **Administrator guard** – only approved users may hold administrator-level capabilities. Any other admin (created through a vulnerable plugin, promoted, or inserted straight into the database) loses its rights at once, is demoted to Subscriber, gets a random password and is logged out. Approve & restore with one click.
* **Hardening** – XML-RPC off, ?author= scans / REST users endpoint / users sitemap / oEmbed author hidden, one generic login error.
* **File monitor** – WordPress core vs. official checksums, wordpress.org plugins vs. official checksums, wp-content vs. a local baseline, any PHP file in uploads. Plugin/theme updates are accepted automatically.
* **Security log & alerts** – logins, lockouts, users, roles, plugins, themes, code-editor edits, critical options; e-mail alerts and admin notices; CSV export.
* Persian (fa_IR) translation included.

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

== Notes ==

* Single-site only for the hidden login (multisite: the other modules work).
* If the site is behind Cloudflare or a reverse proxy, set "Read the visitor IP from" accordingly.
* Author archive pages are redirected to the home page for visitors while "Hide usernames" is on.
