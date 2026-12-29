<?php
/**
 * Admin network allowlist matching.
 *
 * @package guard25
 */

// phpcs:disable

use guard25\Admin_Allowlist;

$networks = array( '203.0.113.0/24', '198.51.100.7', '2001:db8:1::/48' );

guard25_check( Admin_Allowlist::allows( '203.0.113.42', $networks ), 'address in an IPv4 range' );
guard25_check( Admin_Allowlist::allows( '198.51.100.7', $networks ), 'single address' );
guard25_check( ! Admin_Allowlist::allows( '198.51.100.8', $networks ), 'neighbour of a single address' );
guard25_check( ! Admin_Allowlist::allows( '203.0.114.1', $networks ), 'outside the IPv4 range' );
guard25_check( Admin_Allowlist::allows( '2001:db8:1:ffff::1', $networks ), 'address in an IPv6 range' );
guard25_check( ! Admin_Allowlist::allows( '2001:db8:2::1', $networks ), 'outside the IPv6 range' );
guard25_check( ! Admin_Allowlist::allows( '', $networks ), 'unknown address is outside' );
guard25_check( ! Admin_Allowlist::allows( '203.0.113.42', array() ), 'empty list allows nobody (the gate is off then)' );

guard25_check( Admin_Allowlist::login_action_open( 'postpass' ), 'password protected posts stay open' );
guard25_check( Admin_Allowlist::login_action_open( 'logout' ), 'logout stays open' );
guard25_check( Admin_Allowlist::login_action_open( 'confirmaction' ), 'privacy confirmation stays open' );
guard25_check( ! Admin_Allowlist::login_action_open( 'login' ), 'login is gated' );
guard25_check( ! Admin_Allowlist::login_action_open( 'lostpassword' ), 'lost password is gated' );
guard25_check( ! Admin_Allowlist::login_action_open( 'rp' ), 'password reset is gated' );

guard25_check( Admin_Allowlist::admin_script_open( '/wp-admin/admin-ajax.php' ), 'admin-ajax.php stays open' );
guard25_check( Admin_Allowlist::admin_script_open( '/blog/wp-admin/admin-post.php' ), 'admin-post.php stays open' );
guard25_check( ! Admin_Allowlist::admin_script_open( '/wp-admin/index.php' ), 'dashboard is gated' );
guard25_check( ! Admin_Allowlist::admin_script_open( '/wp-admin/options.php' ), 'options.php is gated' );
