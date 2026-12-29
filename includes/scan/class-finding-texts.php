<?php
/**
 * Texts of the findings guard25 cloud returns. The service decides what is
 * a problem and how severe it is; the titles and advice are translated here.
 *
 * @package guard25
 */

namespace guard25\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Finding texts by finding ID.
 */
final class Finding_Texts {

	/**
	 * Title and advice of a finding.
	 *
	 * @param string                $id     Finding ID, e.g. "core.modified".
	 * @param array<string, string> $params Values for the text (version, login, ...).
	 * @param string                $name   Malware name (malware.signature).
	 * @return array{0: string, 1: string}|null Title and detail; null for an unknown ID.
	 */
	public static function text( $id, array $params = array(), $name = '' ) {
		$p = static function ( $key ) use ( $params ) {
			return isset( $params[ $key ] ) ? (string) $params[ $key ] : '';
		};
		switch ( $id ) {
			case 'core.modified':
				return array( __( 'WordPress core file was modified', 'guard25' ), __( 'This file is not the same as in the official release. Attackers modify core and plugin files to hide backdoors. Restore it: reinstall WordPress (Dashboard → Updates → Re-install) or the plugin, then run a full scan again.', 'guard25' ) );
			case 'plugins.modified':
				return array( __( 'Plugin file differs from the official release', 'guard25' ), __( 'This file is not the same as in the official release. Attackers modify core and plugin files to hide backdoors. Restore it: reinstall WordPress (Dashboard → Updates → Re-install) or the plugin, then run a full scan again.', 'guard25' ) );
			case 'core.unknown_php':
				return array( __( 'Unknown PHP file in a WordPress core folder', 'guard25' ), __( 'wp-admin and wp-includes contain only files from the official WordPress release. A PHP file that is not part of it is very likely a backdoor. Delete it after checking, then change all passwords.', 'guard25' ) );
			case 'core.root_php':
				return array( __( 'Unknown PHP file in the site root', 'guard25' ), __( 'It is not part of WordPress. Leftover tools and backdoors often sit here. Delete it unless you know what it is.', 'guard25' ) );
			case 'plugins.extra_php':
				return array( __( 'PHP file not part of the official plugin release', 'guard25' ), __( 'The plugin\'s official release on WordPress.org does not contain this file. Attackers add files to trusted plugin folders. Reinstall the plugin from WordPress.org and run a full scan again.', 'guard25' ) );
			case 'malware.upload_php':
				return array( __( 'PHP file in the uploads folder', 'guard25' ), __( 'The uploads folder is for images and documents. A PHP file there is the most common sign of a hacked site: it lets an attacker run code through the browser. Delete it and look for how it got there.', 'guard25' ) );
			case 'malware.double_extension':
				return array( __( 'File disguised with a double extension', 'guard25' ), __( 'A name like image.php.jpg is used to slip PHP code past upload filters. Some servers run it as PHP. Delete it unless you know what it is.', 'guard25' ) );
			case 'malware.signature':
				return array(
					/* translators: %s: malware name. */
					sprintf( __( 'Malware found: %s', 'guard25' ), $name ),
					'EICAR-Test-File' === $name
						? __( 'This is the harmless antivirus test file (EICAR). It proves that the malware scan works. Delete it.', 'guard25' )
						: __( 'This file contains code that matches known malware. Do not open it in the browser. Check it with your developer or host, delete or replace it with a clean copy, change all passwords and look for how it got there.', 'guard25' ),
				);
			case 'files.changed':
				return array( __( 'PHP file changed since the last scan', 'guard25' ), __( 'Fine if you or an update changed it. If nobody did, the site may be compromised. Mark it as reviewed when you know the change.', 'guard25' ) );
			case 'files.new':
				return array( __( 'New PHP file since the last scan', 'guard25' ), __( 'Fine if you installed or updated something. If nobody did, an attacker may have added it. Mark it as reviewed when you know where it comes from.', 'guard25' ) );
			case 'server.php_unsupported':
				/* translators: %s: PHP version. */
				return array( sprintf( __( 'PHP %s gets no security updates any more', 'guard25' ), $p( 'version' ) ), __( 'Security holes found in this PHP version are not fixed. Ask your host to switch to PHP 8.3 or newer.', 'guard25' ) );
			case 'server.php_ending':
				/* translators: %s: PHP version. */
				return array( sprintf( __( 'PHP %s security support ends on 31 December 2026', 'guard25' ), $p( 'version' ) ), __( 'Plan the switch to PHP 8.3 or newer with your host.', 'guard25' ) );
			case 'server.core_update':
				/* translators: %s: version. */
				return array( sprintf( __( 'WordPress %s is available', 'guard25' ), $p( 'version' ) ), __( 'Outdated WordPress is the easiest way in. Update now under Dashboard → Updates.', 'guard25' ) );
			case 'server.plugin_update':
				/* translators: 1: plugin name, 2: version. */
				return array( sprintf( __( 'Update available: %1$s %2$s', 'guard25' ), $p( 'name' ), $p( 'version' ) ), __( 'Updates often fix security holes. Update under Plugins.', 'guard25' ) );
			case 'server.debug_display':
				return array( __( 'Error messages are shown to visitors', 'guard25' ), __( 'WP_DEBUG shows PHP errors on the site, which tells attackers file paths and versions. Set WP_DEBUG_DISPLAY to false in wp-config.php.', 'guard25' ) );
			case 'server.file_edit':
				return array( __( 'The theme and plugin editor is on', 'guard25' ), __( 'Anyone who takes over an administrator account can write PHP code through it. Add define( \'DISALLOW_FILE_EDIT\', true ); to wp-config.php.', 'guard25' ) );
			case 'server.config_world_writable':
				return array( __( 'wp-config.php can be changed by every user on the server', 'guard25' ), __( 'Set its permissions to 640 or 600.', 'guard25' ) );
			case 'server.config_world_readable':
				return array( __( 'wp-config.php can be read by every user on the server', 'guard25' ), __( 'It holds the database password and security keys. Set its permissions to 640 or 600.', 'guard25' ) );
			case 'server.register_role':
				/* translators: %s: role name. */
				return array( sprintf( __( 'Anyone can register and becomes %s', 'guard25' ), $p( 'role' ) ), __( 'Attackers switch this on to give themselves a powerful account. Set Settings → General → New User Default Role to Subscriber or turn registration off.', 'guard25' ) );
			case 'server.no_https':
				return array( __( 'The site does not use HTTPS', 'guard25' ), __( 'Passwords and customer data travel unencrypted. Install a certificate and change the site address to https:// in Settings → General.', 'guard25' ) );
			case 'server.default_prefix':
				return array( __( 'Database tables use the default prefix wp_', 'guard25' ), __( 'Automated SQL injection attacks assume wp_. Not urgent; change it at the next migration.', 'guard25' ) );
			case 'server.auto_prepend':
				/* translators: %s: file path. */
				return array( __( 'PHP runs a file before every request', 'guard25' ), sprintf( __( 'auto_prepend_file points to %s. Firewalls do this, and so does malware. Make sure you know this file.', 'guard25' ), $p( 'path' ) ) );
			case 'users.guessable_name':
				/* translators: %s: user login. */
				return array( sprintf( __( 'Administrator with the guessable name "%s"', 'guard25' ), $p( 'login' ) ), __( 'Brute-force attacks try this name first. Create a new administrator with a personal name, move the content to it, and delete this account.', 'guard25' ) );
			case 'users.new_admin':
				/* translators: %s: user login. */
				return array( sprintf( __( 'New administrator this week: %s', 'guard25' ), $p( 'login' ) ), __( 'Attackers create administrator accounts to keep access. If nobody on your team created it, delete it now and change all passwords.', 'guard25' ) );
			case 'users.no_2fa':
				/* translators: %s: user login. */
				return array( sprintf( __( 'Administrator without two-factor login: %s', 'guard25' ), $p( 'login' ) ), __( 'A stolen password is enough to take this account over. Set up two-factor login under Users → Two-Factor Login.', 'guard25' ) );
			case 'users.many_admins':
				/* translators: %s: number of administrators. */
				return array( sprintf( __( '%s administrators', 'guard25' ), $p( 'count' ) ), __( 'Every administrator account is a way in. Give people the lowest role that lets them work.', 'guard25' ) );
			case 'users.role_admin_powers':
				/* translators: %s: role name. */
				return array( sprintf( __( 'Role "%s" has administrator powers', 'guard25' ), $p( 'role' ) ), __( 'Roles other than Administrator should not be able to change site settings. Attackers hide access this way. Remove the manage_options capability from this role.', 'guard25' ) );
			case 'public_files.vcs':
				return array( __( 'Version control folder in the web folder', 'guard25' ), __( 'Attackers download .git folders to get the full source code and often passwords. Delete it from the server or block it in the web server.', 'guard25' ) );
			case 'public_files.config_copy':
				return array( __( 'Copy of wp-config.php in the web folder', 'guard25' ), __( 'Copies are not run as PHP, so the browser shows the database password and keys. Delete it now and change the database password.', 'guard25' ) );
			case 'public_files.env':
				return array( __( 'Environment file in the web folder', 'guard25' ), __( '.env files usually hold passwords and API keys. Move it out of the web folder or delete it.', 'guard25' ) );
			case 'public_files.db_backup':
				return array( __( 'Database backup in the web folder', 'guard25' ), __( 'Anyone who guesses the name downloads your whole database: customers, orders, password hashes. Move it out of the web folder.', 'guard25' ) );
			case 'public_files.site_backup':
				return array( __( 'Site backup in the web folder', 'guard25' ), __( 'A downloadable backup contains wp-config.php and the database. Move it out of the web folder.', 'guard25' ) );
			case 'public_files.phpinfo':
				return array( __( 'PHP information or test page', 'guard25' ), __( 'Pages like this tell attackers your exact server setup. Delete it.', 'guard25' ) );
			case 'public_files.adminer':
				return array( __( 'Database tool in the web folder (Adminer)', 'guard25' ), __( 'Adminer gives full database access to anyone with the password and is attacked constantly. Delete it.', 'guard25' ) );
			case 'public_files.installer':
				return array( __( 'Leftover installer', 'guard25' ), __( 'Migration and backup installers can reinstall or take over the site. Delete it.', 'guard25' ) );
			case 'public_files.log':
				return array( __( 'Log file in the web folder', 'guard25' ), __( 'Logs leak file paths, plugin names and sometimes user data. Delete it and log outside the web folder.', 'guard25' ) );
			case 'wp.xmlrpc_enabled':
				return array( __( 'XML-RPC is switched on', 'guard25' ), __( 'xmlrpc.php accepts method calls. Attackers use it to try many passwords in one request and for pingback attacks. If no app or service needs it (the Jetpack and WordPress mobile apps used to), switch it off with a security plugin setting or block xmlrpc.php in the web server. guard25 already counts its failed logins.', 'guard25' ) );
			case 'wp.user_enumeration':
				return array( __( 'User names can be listed without logging in', 'guard25' ), __( 'Anyone can learn the login names of authors through /?author=1 or the REST API user list, which gives password guessing attacks half the work. Block author archives for anonymous visitors and restrict /wp-json/wp/v2/users to logged-in users, for example with a security plugin setting.', 'guard25' ) );
			case 'wp.admin_username':
				/* translators: %s: user login. */
				return array( sprintf( __( 'Administrator with the login name "%s"', 'guard25' ), '' !== $p( 'login' ) ? $p( 'login' ) : 'admin' ), __( 'Password guessing attacks try "admin" first. Create a new administrator with a personal name, move the content to it, and delete this account.', 'guard25' ) );
			case 'wp.https_missing':
				return array( __( 'The site address does not use HTTPS', 'guard25' ), __( 'Passwords, session cookies and customer data travel unencrypted. Install a certificate (most hosts offer a free one) and change both addresses to https:// in Settings → General.', 'guard25' ) );
			case 'headers.hsts_missing':
				return array( __( 'HTTPS is not enforced with HSTS', 'guard25' ), __( 'Without a Strict-Transport-Security header of at least 180 days (max-age=15552000), a visitor on a hostile network can be downgraded to plain HTTP. Add the header in the web server or CDN once every page works over HTTPS.', 'guard25' ) );
			case 'headers.frame_protection_missing':
				return array( __( 'Pages can be framed by other sites', 'guard25' ), __( 'Neither X-Frame-Options nor a Content-Security-Policy frame-ancestors rule is sent, so another site can show your pages in a hidden frame and trick visitors into clicks (clickjacking). Send X-Frame-Options: SAMEORIGIN or frame-ancestors \'self\'.', 'guard25' ) );
			case 'headers.nosniff_missing':
				return array( __( 'Browsers may guess file types', 'guard25' ), __( 'Send X-Content-Type-Options: nosniff, so a browser never runs an uploaded file as a script because it looks like one.', 'guard25' ) );
			case 'headers.referrer_policy_missing':
				return array( __( 'No referrer policy', 'guard25' ), __( 'Without a Referrer-Policy header, full page addresses (which can contain order or reset links) are sent to other sites. Send Referrer-Policy: strict-origin-when-cross-origin.', 'guard25' ) );
			case 'headers.csp_missing':
				return array( __( 'No Content Security Policy', 'guard25' ), __( 'A Content-Security-Policy header limits where scripts may load from, which stops many injected scripts and card skimmers. Start with a report-only policy, then enforce it.', 'guard25' ) );
			case 'content.obfuscated_script':
			case 'content.hidden_iframe':
			case 'content.redirect':
			case 'content.foreign_script':
				return self::content( $id, $p( 'label' ), $p( 'kind' ) );
		}
		return null;
	}

	/**
	 * Title and advice of an injected script finding.
	 *
	 * @param string $id    Finding ID.
	 * @param string $label Post title or setting name.
	 * @param string $kind  post or option.
	 * @return array{0: string, 1: string}
	 */
	private static function content( $id, $label, $kind ) {
		$what = array(
			'content.obfuscated_script' => __( 'Obfuscated script', 'guard25' ),
			'content.hidden_iframe'     => __( 'Hidden iframe', 'guard25' ),
			'content.redirect'          => __( 'Redirect to another site', 'guard25' ),
			'content.foreign_script'    => __( 'Script from another site', 'guard25' ),
		);
		if ( 'option' === $kind ) {
			return array(
				/* translators: 1: what was found, 2: option name. */
				sprintf( __( '%1$s in the setting %2$s', 'guard25' ), $what[ $id ], $label ),
				__( 'Settings like widgets and theme options are a favourite place to hide injected scripts. If nobody on your team added it, remove it and change all passwords.', 'guard25' ),
			);
		}
		return array(
			/* translators: 1: what was found, 2: post title. */
			sprintf( __( '%1$s in "%2$s"', 'guard25' ), $what[ $id ], $label ),
			__( 'Injected scripts send visitors to scam sites or steal card data at checkout. If nobody on your team added it, remove it from the content and change all passwords.', 'guard25' ),
		);
	}
}
