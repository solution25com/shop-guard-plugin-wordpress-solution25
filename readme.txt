=== guard25 ===
Contributors: solution25
Tags: security, two-factor, firewall, malware scan, login security
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 0.4.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free two-factor login, IP blocking, firewall and configuration lock, with optional guard25 cloud services for malware scans and alerts.

== Description ==

guard25 protects your WordPress site and WooCommerce store against password guessing, account takeover and tampering.

**Free, without a license:** everything that runs on your site works as soon as you activate the plugin, without an account or a license, and never contacts an outside service:

* Two-factor login and IP blocking (details below).
* A firewall that runs before WordPress: blocked addresses and attack probes are refused before WordPress loads.
* A configuration lock: once switched on with WP-CLI (`wp guard25 lock`), nobody can change guard25 or switch it off from the browser, not even an administrator with a stolen account. It unlocks only on the server (`wp guard25 unlock --minutes=30`).
* An activity log of logins, blocks, plugin and theme changes, new administrators, role and password changes and settings changes.
* A weak password test of administrator, shop manager and editor accounts (on your server; password hashes never leave it).
* Emails to users about their own account: login from a new IP address, password changed, recovery code used.
* Login sessions: see where each account is logged in (time, IP address, browser), end one session or all others; other sessions end after a two-factor change.
* Instant log entries (and, with email alerts, emails) for site-critical changes: site address, admin email, registration and default role, WooCommerce payment methods and store emails, saves in the theme and plugin file editors, and executable code added to posts, pages, widgets, the Customizer or header and footer script settings.
* An admin network allowlist: wp-login.php, the dashboard and administrator logins only from the networks you list.

**Optional guard25 cloud services:** with a guard25 for WordPress license from my.solution25 (keys start with S25-WP) the plugin connects to guard25 cloud, which runs these services on its own servers for your site:

* Leaked password protection: passwords are checked against billions of passwords from data breaches when they are set and at login (only the first 5 characters of a one-way hash are sent).
* File and malware scan: guard25 cloud compares your WordPress and plugin files with the official releases and checks unknown files against its malware signatures.
* Security scan: guard25 cloud checks the server setup, administrators and roles, exposed files and injected scripts.
* Email alerts: guard25 cloud emails you about new plugins, administrator and permission changes, settings changes, file tampering, suspicious logins and new scan findings.
* Activity history: the activity log kept on guard25 cloud for a year, where an attacker cannot delete it.
* Uptime monitoring, vulnerability alerts and weekly security reports.
* IP reputation feed, off-site alerts and the cloud check of suspicious files.
* Domain and certificate monitoring, blocklist monitoring, alerts to Slack, Teams and webhooks.
* Payment page script monitoring: alerts when a new or changed script appears on the cart, checkout, account or login page (card skimmers).
* Virtual patches: signed firewall rules from guard25 cloud that stop attacks on known plugin vulnerabilities until you can update.
* The security scan also checks XML-RPC, user name enumeration and the security headers of the site.
* The License screen shows the license and the status of these services.

Everything that runs on your site keeps working when there is no license or when a license ends.

**Block attacking IP addresses**

* An IP address is blocked after a number of failed logins (3 by default) within a time window you choose.
* Choose how long the block lasts, from 5 minutes to permanently.
* Choose whether a blocked IP loses access to the whole site, or only to login.
* Failed logins are counted on the WordPress login page, the WooCommerce My Account form, XML-RPC and REST API application passwords.
* Block and unblock IP addresses by hand, with a reason.
* An allowlist of IP addresses and ranges (CIDR) that are never blocked.
* Works behind proxies, load balancers and Cloudflare, without letting visitors fake their IP address.

**Two-factor login**

* After the password, logging in also needs a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Authy and others).
* Each user gets 10 single-use recovery codes for a lost phone, shown once and stored only as hashes.
* Choose who must use it: optional, required for administrators (default), or required for all staff (shop managers, editors, authors and contributors too).
* A grace period (3 days by default, 0 to 30) to set it up, with a red reminder on every dashboard screen. When it runs out, the account is locked until two-factor login is set up.
* Enforced on the server: browser sessions that were not opened with the code are logged out, and password logins over XML-RPC, AJAX and the REST API (for example JWT plugins) are refused for these accounts. Application passwords keep working.
* Wrong codes count towards IP blocking. After 10 wrong codes, logins of the account are paused for 15 minutes.
* The secret key is stored encrypted with the security keys of your wp-config.php. The QR code is drawn in the browser, so the secret never leaves your site.
* Administrators can remove two-factor login from a user who lost both phone and recovery codes. That user must set it up again right after the next login.
* The Users list shows who has two-factor login on, who still has time and who is locked.

**Firewall before WordPress**

* Switch it on under guard25 → Firewall. guard25 adds a small loader through `.user.ini` or `.htaccess` (PHP `auto_prepend_file`), so blocked addresses cost no WordPress boot and no database query.
* Refuses blocked IP addresses, requests that are never legitimate (path traversal, PHP stream wrappers, SQL injection and script injection in the query string) and PHP files run from the uploads folder.
* Emergency switch: create an empty file `wp-content/guard25/disabled`.

**Activity log**

* guard25 records logins, failed logins, blocks, unblocks, two-factor events, plugin and theme changes, new administrators, role and password changes, settings changes and license changes with time, user and IP address in your own database. Old entries are deleted automatically after the number of days you choose (90 by default).

guard25 is managed in the WordPress admin. Shoppers only notice it when they are blocked.

== Installation ==

1. Upload the `guard25` folder to `/wp-content/plugins/`, or install it under Plugins → Add New Plugin.
2. Activate the plugin. IP blocking is on right away; two-factor login is required for administrators by default, with 3 days to set it up.
3. Go to **guard25 → Settings**. Add your own fixed IP address to the allowlist so you cannot lock yourself out, and choose who must use two-factor login.
4. Set up two-factor login for your own account under **Users → Two-factor login**.
5. Optional: switch on the firewall under **guard25 → Firewall**, and the configuration lock on the server with `wp guard25 lock`.
6. Optional: to use the guard25 cloud services, get a license on my.solution25 and paste the key under **guard25 → License**.

== Frequently Asked Questions ==

= Do I need a license? =

No, not for anything that runs on your site: two-factor login, IP blocking, the firewall, the configuration lock, the activity log, the weak password test, account emails, login sessions, alerts for site-critical changes and the admin network allowlist are free and work without a license or an account. A guard25 license is only needed for the services that run on guard25 cloud (leaked password protection, file and malware scan, security scan, email alerts, activity history, uptime monitoring, vulnerability alerts, IP reputation feed, off-site alerts, security reports).

= I blocked myself. How do I get back in? =

Wait until the block expires, or use one of these:

* With WP-CLI: `wp guard25 ip unblock <your-ip>` (or `wp guard25 ip unblock --all`).
* Add `define( 'GUARD25_DISABLE_IP_BLOCKING', true );` to `wp-config.php`, log in, unblock your IP under **guard25 → Blocked IPs**, then remove the line again.

= I lost my phone and my recovery codes. How do I get back in? =

Ask another administrator to open your user under **Users** and click **Remove two-factor login**. Or use one of these:

* With WP-CLI: `wp guard25 2fa reset <your-username>`.
* Add `define( 'GUARD25_DISABLE_2FA', true );` to `wp-config.php`, log in, then remove the line again. While it is there, two-factor login is off for everyone.

After a reset you have to set up two-factor login again right after logging in.

= Can apps and integrations still log in when two-factor login is required? =

Yes, with application passwords (Users → Profile → Application Passwords). Logins with the account password over XML-RPC and the REST API are refused, because they cannot ask for the code.

= My site is behind Cloudflare or a proxy and every visitor has the same IP. =

Go to **guard25 → Settings → IP addresses** and choose where the visitor IP is read from. The settings screen shows what your current request contains, to help you pick.

= Does guard25 need WooCommerce? =

No. It works on any WordPress site. When WooCommerce is active, failed logins on the My Account form are counted too.

= Does guard25 send data to other services? =

Not without a license. Everything that runs on your site works entirely on your own server and stores its data in your own database. Only after an administrator activates a guard25 license does the plugin contact guard25 cloud, which checks the license and runs the cloud services. See External services below.

= What happens when the license ends or guard25 cloud cannot be reached? =

The guard25 cloud services stop, and the WordPress Dashboard and Plugins screens show a short notice. Everything that runs on your site keeps running. guard25 checks the license with guard25 cloud once an hour; if guard25 cloud cannot be reached, the services keep running for 10 days (the 3-day license token plus 7 days).

= The admin network allowlist locked me out. =

Use one of these:

* With WP-CLI: `wp guard25 admin-networks clear` (or `wp guard25 admin-networks add <your-ip>`).
* Add `define( 'GUARD25_ADMIN_ALLOWLIST_DISABLE', true );` to `wp-config.php`, log in, fix the list under **guard25 → Settings → IP addresses**, then remove the line again.

= I locked the configuration and need to change a setting. =

Unlock it on the server for a while: `wp guard25 unlock --minutes=30`. It locks again by itself. `wp guard25 lock --off` switches the lock off.

= How do I move the license to another site or reinstall guard25? =

Disconnect first under guard25 → License → Disconnect, then delete the plugin. Deleting the plugin also tries to free the license, but only briefly; if it could not reach guard25 cloud, disconnect the old site on my.solution25. Switching the plugin off does not free the license.

= A file guard25-waf.php stays in the site folder after I switched the firewall off. =

It is an empty PHP file. PHP may keep loading it for a while after its setting was removed from `.user.ini` or `.htaccess`, so guard25 keeps it until the setting has been gone for at least an hour and deletes it then. If guard25 could not remove the setting, the Firewall screen says so and guard25 tries again. After the plugin was deleted the empty file stays; delete it once no `auto_prepend_file` line mentions it.

== External services ==

**guard25 cloud** (run by solution25, servers in the EU) holds guard25 licenses and runs the server features of a license. It is optional: nothing that runs on your site contacts it. The plugin only contacts it after an administrator installs a license.

* "Get your key" under guard25 → License opens the guard25 page on my.solution25, where the license key is bought. The link contains the address of the License screen, so the page can send the administrator back. Nothing is sent from the site itself.
* Activating a license (activating confirms what the License screen says is sent) sends to guard25 cloud: the license key, a random installation ID, the site address (domain) and the WordPress and guard25 versions.
* While connected, the site checks in once an hour and sends: the installation ID, the site address, the WordPress and guard25 versions, the home page address (only if the license includes uptime, domain, blocklist or script monitoring), the alert channel addresses and webhook secret (only with alerts to Slack, Teams and webhooks), the email addresses guard25's alerts go to (the site's admin email address unless other addresses are set; only if the license includes emails from guard25 cloud: off-site alerts, uptime, vulnerability alerts or security reports), and, with the consent given on activation, the PHP and WooCommerce versions, the site language, whether it is a multisite, which guard25 protections are switched on and counts (failed logins and blocks of the last 7 days). It then reads the status of the server features for the License screen.
* Only if the license includes the feature:
    * Leaked password protection: when a password is set or used to log in, the first 5 characters of its SHA-1 hash. guard25 cloud answers with the hash endings of breached passwords in that range, and the match is made on your site; the password never leaves it.
    * File and malware scan: during a scan, the path, size and fingerprints (MD5, SHA-256) of the files in the WordPress folder, with the WordPress and plugin versions. Files that do not match an official WordPress or plugin release and are scripts or small files are sent once with their content, so guard25 cloud can check them against its malware signatures; it keeps only their fingerprint and the result, never the content.
    * Security scan: during a scan, the PHP and WordPress versions and available updates, security settings from wp-config.php (debug output, file editor, file permissions, table prefix, auto_prepend_file; never its passwords or keys), whether anyone can register and the default role, administrator usernames with registration date and two-factor status, roles with administrator powers, the names of the files in the site root, wp-content and uploads, and the script, iframe and redirect tags found in posts and settings.
    * Email alerts: the text of each alert (event, message, username and IP address it names). guard25 cloud emails it to the alert addresses.
    * Vulnerability alerts: once a day, the names (slugs) and versions of WordPress and of the installed plugins and themes. guard25 cloud looks them up in the WPVulnerability database (https://www.wpvulnerability.com/, CC0 data) and emails new vulnerabilities.
    * Security reports: once a day, counts for the weekly email report: failed administrator and customer logins and blocked IP addresses of the last 24 hours, administrators and administrators without two-factor login.
    * Activity history and off-site activity log and alerts: every new activity log event as it is logged, with the username and IP address it names (also of customers, for example after a failed login), kept for up to a year; critical events are emailed. Can be switched off under guard25 → Settings → Activity log → "Off-site copy of the activity log".
    * IP reputation feed: once an hour, the IP addresses the site blocked since the last time (IPv6 as their /64 network) and why (failed logins, customer logins or blocked by hand). In return the site gets the list of known attacking addresses, which it keeps away from the login.
    * Uptime monitoring: guard25 cloud opens the home page address every 5 minutes and emails when the site goes down and comes back.
    * Domain, blocklist and script monitoring: the home page address is sent with the check-in (as for uptime monitoring). guard25 cloud checks its certificate, DNS records, domain registration and blocklist entries from outside and emails changes.
    * Payment page script monitoring: when visitors who are not logged in to the dashboard open the home, cart, checkout, My Account or login page (at most every 10 minutes per page), the site records the page address without its query, the addresses of the page's scripts, whether each has an integrity attribute, and a SHA-256 fingerprint of the structure of each inline script (texts and numbers removed; the script itself is never sent). This list is sent to guard25 cloud at most every 15 minutes when it changed, or every 6 hours. guard25 cloud may download the external scripts to notice changes. Approving a script sends its address (or host, or fingerprint) and your reason.
    * Alerts to Slack, Teams and webhooks: the channel addresses and the webhook secret entered under guard25 → Settings are sent with the check-in and stored encrypted by guard25 cloud, which posts each alert (subject and lines, as in the email) to them.
    * Virtual patches: every 6 hours the site downloads the signed rule set from guard25 cloud. Nothing about the site is sent beyond the license token; blocked requests are recorded in the activity log on your site.
* Passwords, password hashes, orders and customer data are never sent.
* How to stop it: guard25 → License → Disconnect. Deleting the plugin also tries to free the license and removes the connection details; switching the plugin off keeps the license on the site.
* The off-site activity log sends with each upload a random ID of this site's activity log, created once and deleted with the log when the plugin is deleted.

guard25 cloud privacy policy: https://solution25.com/datenschutzerklaerung/
guard25 cloud imprint: https://solution25.com/impressum/

== Third-party libraries ==

* [qrcode-generator](https://github.com/kazuhikoarase/qrcode-generator) 2.0.4 by Kazuhiko Arase, MIT license (assets/vendor/qrcode-generator). Draws the two-factor QR code in the browser.

== Changelog ==

= 0.4.0 =
* The license page lists what the key switches on and links to my.solution25 to get one, without plans or prices; activating confirms the terms, no separate checkbox.

= 0.3.2 =
* Fixed: switching the firewall off never deletes its loader while PHP may still load it, and reports when `.user.ini` or `.htaccess` could not be changed.
* Fixed: the off-site activity log keeps an event waiting until guard25 cloud confirms it, shows refused events, and retries the rest.
* Deleting the plugin tries to free the license for another site.
* License screen: virtual patches show how many are available and how many are applied.

= 0.3.1 =
* Fixed: a fatal error on every request caused by a wrong class reference; the unused cloud unlock was removed.
* Free: login sessions, instant alerts for site-critical changes, admin network allowlist (`wp guard25 admin-networks`).
* With a license: domain and blocklist monitoring, alerts to Slack, Teams and webhooks, payment page script monitoring (guard25 → Scripts), virtual patches, and hardening checks in the security scan.

= 0.3.0 =
* Free on every site: the firewall before WordPress, the configuration lock (switched on with WP-CLI), the activity log, the weak password test and account emails.
* With a license, on guard25 cloud: leaked password protection, the file and malware scan, the security scan, email alerts and the activity history.

= 0.2.0 =
* Two-factor login and IP blocking work without a license.
* Optional guard25 cloud services with a license: uptime monitoring, vulnerability alerts, IP reputation feed, off-site activity log and alerts, security reports.
* License keys of guard25 for WordPress start with S25-WP; keys of guard25 for Shopware are refused. One license covers one site.

= 0.1.0 =
* First version: IP blocking after failed logins, manual blocking, allowlist, two-factor login, WP-CLI commands.
