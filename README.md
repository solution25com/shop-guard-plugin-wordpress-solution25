# guard25 for WordPress

**Security for your WordPress site and WooCommerce store, by [solution25](https://solution25.com/en/guard25/).**
Login bots are stopped, a stolen password is no longer enough to get in, and a hijacked administrator account cannot
switch the protection off.

[Product page](https://solution25.com/en/guard25/) · [Get a license](https://my.solution25.com) ·
[Book a consultation](https://solution25.com/en/contact/)

guard25 is built by solution25, made in Germany. It is also available for
[Shopware 6](https://github.com/solution25com/shop-guard-plugin-shopware-6-solution25) and Magento.

## Free, without a license

Everything that runs on your site works as soon as you activate the plugin, without an account or a license, and never
contacts an outside service:

* **Two-factor login** with any authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden,
  Authy and others), 10 single-use recovery codes, required for administrators by default and enforced on the server
  (XML-RPC, AJAX and REST API password logins are refused; application passwords keep working).
* **IP blocking** after failed logins on the WordPress login page, the WooCommerce My Account form, XML-RPC and REST API
  application passwords, with manual blocks, an allowlist of IP addresses and CIDR ranges, and support for proxies,
  load balancers and Cloudflare.
* **A firewall that runs before WordPress**: blocked addresses and attack probes are refused before WordPress loads.
* **A configuration lock**: once switched on with WP-CLI (`wp guard25 lock`), nobody can change guard25 or switch it off
  from the browser, not even an administrator with a stolen account. It unlocks only on the server
  (`wp guard25 unlock --minutes=30`).
* **An activity log** of logins, blocks, plugin and theme changes, new administrators, role and password changes and
  settings changes.
* **A weak password test** of administrator, shop manager and editor accounts, on your server.
* **Login sessions**: see where each account is logged in and end one session or all others.
* **Alerts for site-critical changes**: site address, admin email, registration and default role, WooCommerce payment
  methods, theme and plugin file editor saves, and code added to posts, pages, widgets or header and footer scripts.
* **An admin network allowlist**: `wp-login.php`, the dashboard and administrator logins only from the networks you list.
* **Account emails** to users: login from a new IP address, password changed, recovery code used.

## guard25 cloud services, with a license

With a guard25 for WordPress license from [my.solution25.com](https://my.solution25.com) (keys start with `S25-WP`) the
plugin connects to guard25 cloud, which runs these services for your site:

* **Leaked password protection**: passwords are checked against known data breaches when they are set and at login.
  Only the first 5 characters of a one-way hash are sent.
* **File and malware scan**: your WordPress and plugin files are compared with the official releases, and unknown files
  are checked against malware signatures.
* **Security scan**: server setup, administrators and roles, exposed files, injected scripts, XML-RPC, user name
  enumeration and security headers.
* **Email alerts** about new plugins, administrator and permission changes, settings changes, file tampering, suspicious
  logins and new scan findings, also to Slack, Microsoft Teams and webhooks.
* **Activity history**: an off-site copy of the activity log, kept for a year, where an attacker cannot delete it.
* **Monitoring**: uptime, domain and certificate, blocklist, and payment page scripts (card skimmers on the cart,
  checkout, account and login pages).
* **Vulnerability alerts, virtual patches** for known plugin vulnerabilities, an **IP reputation feed** and **weekly
  security reports**.

Everything that runs on your site keeps working when there is no license or when a license ends.

## Requirements

* WordPress 6.5 or newer (tested up to 7.2)
* PHP 7.4 or newer
* WooCommerce is optional. When it is active, failed logins on the My Account form are counted too.

## Installation

1. Upload the plugin folder to `/wp-content/plugins/`, or install it under **Plugins → Add New Plugin**.
2. Activate the plugin. IP blocking is on right away; two-factor login is required for administrators by default, with
   3 days to set it up.
3. Go to **guard25 → Settings**. Add your own fixed IP address to the allowlist so you cannot lock yourself out, and
   choose who must use two-factor login.
4. Set up two-factor login for your own account under **Users → Two-factor login**.
5. Optional: switch on the firewall under **guard25 → Firewall**, and the configuration lock on the server with
   `wp guard25 lock`.
6. Optional: to use the guard25 cloud services, get a license on [my.solution25.com](https://my.solution25.com) and
   paste the key under **guard25 → License**.

## Pricing and license

* The plugin features listed under *Free, without a license* cost nothing.
* A guard25 license costs **$276 per site per year** ($23 a month), billed yearly, plus applicable taxes.
* One license covers one live site and one non-public test system. Every further site or system needs its own license.
* The license renews every year and can be cancelled up to one month before the end of the term.
* Optional one-time setup by solution25: **$575 per site** (installation, two-factor login, allowlists and alerts
  configured, first scan, handover call).
* Agencies with 5 or more sites: agency packages with a Partner API.
  [Ask for agency pricing](https://solution25.com/en/contact/).

The plugin code is licensed under the [GPLv2 or later](https://www.gnu.org/licenses/gpl-2.0.html).

## Frequently asked questions

**I blocked myself. How do I get back in?** Wait until the block expires, run `wp guard25 ip unblock <your-ip>`, or add
`define( 'GUARD25_DISABLE_IP_BLOCKING', true );` to `wp-config.php`, unblock your IP under **guard25 → Blocked IPs**
and remove the line again.

**I lost my phone and my recovery codes.** Another administrator can click **Remove two-factor login** on your user,
or run `wp guard25 2fa reset <your-username>`.

**I locked the configuration and need to change a setting.** Unlock it on the server for a while:
`wp guard25 unlock --minutes=30`. It locks again by itself.

**Does guard25 send data to other services?** Not without a license. Only after an administrator activates a guard25
license does the plugin contact guard25 cloud. Passwords, password hashes, orders and customer data are never sent. The
full list is in the *External services* section of [readme.txt](readme.txt).

**What can guard25 not protect against?** Anyone with shell, file or database access to the server.

More answers in [readme.txt](readme.txt).

## Support

* Product page: [solution25.com/en/guard25](https://solution25.com/en/guard25/)
* Contact: [contact@solution25.com](mailto:contact@solution25.com) · +1 929 264 7602 ·
  [contact form](https://solution25.com/en/contact/) (reply within 24 hours)
* A person answers, not a chatbot.
