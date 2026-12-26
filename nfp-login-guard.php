<?php
/**
 * Plugin Name:       NFP Login Guard
 * Description:       Hides the login URL, limits failed logins, blocks unknown administrator accounts, hardens XML-RPC and user enumeration, watches files for changes, quarantines suspicious files with optional AI analysis, runs a web application firewall and malware-signature scans, and keeps a security log.
 * Version:           2.1.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            nfpsmart
 * License:           GPL-2.0-or-later
 * Text Domain:       nfp-login-guard
 * Domain Path:       /languages
 */

defined( 'ABSPATH' ) || exit;

define( 'NFP_LG_VERSION', '2.1.0' );
define( 'NFP_LG_DB_VERSION', '1' );
define( 'NFP_LG_FILE', __FILE__ );
define( 'NFP_LG_DIR', plugin_dir_path( __FILE__ ) );
define( 'NFP_LG_URL', plugin_dir_url( __FILE__ ) );

// Firewall fallback: if the auto_prepend_file loader is not installed, run the
// firewall now, as early as a normal plugin can.
if ( ! defined( 'NFP_LG_WAF_LOADED' ) && is_file( WP_CONTENT_DIR . '/nfp-lg-data/waf/config.php' ) ) {
	define( 'NFP_LG_WAF_DATA', WP_CONTENT_DIR . '/nfp-lg-data/waf/' );
	define( 'NFP_LG_WAF_AS_PLUGIN', true );
	require NFP_LG_DIR . 'waf/bootstrap.php';
}

require_once NFP_LG_DIR . 'includes/class-settings.php';
require_once NFP_LG_DIR . 'includes/class-utils.php';
require_once NFP_LG_DIR . 'includes/class-logger.php';
require_once NFP_LG_DIR . 'includes/class-notifier.php';
require_once NFP_LG_DIR . 'includes/class-login-url.php';
require_once NFP_LG_DIR . 'includes/class-limit-login.php';
require_once NFP_LG_DIR . 'includes/class-admin-guard.php';
require_once NFP_LG_DIR . 'includes/class-hardening.php';
require_once NFP_LG_DIR . 'includes/class-heuristics.php';
require_once NFP_LG_DIR . 'includes/class-file-monitor.php';
require_once NFP_LG_DIR . 'includes/class-quarantine.php';
require_once NFP_LG_DIR . 'includes/class-ai.php';
require_once NFP_LG_DIR . 'includes/class-firewall.php';
require_once NFP_LG_DIR . 'includes/class-signatures.php';
require_once NFP_LG_DIR . 'includes/class-activity.php';
require_once NFP_LG_DIR . 'includes/class-plugin.php';

// Loaded everywhere (the weekly e-mail uses its health check); hooks are added only in wp-admin.
require_once NFP_LG_DIR . 'admin/class-admin-page.php';

register_activation_hook( __FILE__, array( 'NFP_LG_Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'NFP_LG_Plugin', 'deactivate' ) );

NFP_LG_Plugin::instance();
