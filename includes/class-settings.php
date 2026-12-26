<?php
/**
 * Plugin settings: one option array with defaults.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Settings {

	const OPTION = 'nfp_lg_settings';

	/** @var array|null */
	private static $cache = null;

	public static function defaults() {
		return array(
			// Login URL.
			'login_url_enabled'   => 1,
			'login_slug'          => '',
			'blocked_behavior'    => '404', // 404 | home.

			// Limit login attempts.
			'limit_enabled'       => 1,
			'max_attempts'        => 5,
			'attempt_window'      => 15,   // Minutes in which failures are counted.
			'lockout_minutes'     => 30,
			'max_lockouts'        => 3,    // Lockouts before the long lockout.
			'long_lockout_hours'  => 24,
			'ip_whitelist'        => '',
			'ip_source'           => 'REMOTE_ADDR', // REMOTE_ADDR | HTTP_CF_CONNECTING_IP | HTTP_X_FORWARDED_FOR | HTTP_X_REAL_IP.

			// Admin guard.
			'guard_enabled'       => 1,
			'allowed_admins'      => array(), // User IDs.
			'pending_admins'      => array(), // User IDs found at activation, awaiting review.
			'guard_reset_password'=> 1,

			// Hardening.
			'disable_xmlrpc'      => 1,
			'block_enumeration'   => 1,
			'generic_login_error' => 1,
			'disable_file_edit'   => 0,

			// File monitor.
			'files_enabled'       => 1,
			'files_frequency'     => 'twicedaily', // hourly | twicedaily | daily.
			'files_deep'          => 1, // Pattern-scan every PHP file, not only changed ones.
			'files_exclude'       => "wp-content/cache\nwp-content/upgrade\nwp-content/uploads/cache",

			// AI analysis.
			'ai_enabled'          => 0,
			'ai_consent'          => 0,
			'ai_provider'         => 'anthropic', // anthropic | openai | custom.
			'ai_model'            => '',
			'ai_endpoint'         => '',
			'ai_key'              => '', // Encrypted.

			// Firewall.
			'waf_mode'            => 'learning', // off | learning | protect.
			'waf_groups'          => array( 'sqli', 'xss', 'lfi', 'rce', 'upload', 'paths', 'bots' ),
			'waf_generic_clients' => 0,
			'waf_rate_limit'      => 240,
			'waf_rate_block_min'  => 10,
			'waf_autoblock_hits'  => 5,
			'waf_autoblock_min'   => 60,
			'waf_404_limit'       => 30,
			'waf_blacklist'       => '',
			'waf_countries'       => '',
			'waf_exceptions'      => array(),
			'waf_secret'          => '',
			'waf_chain'           => '',
			'waf_installed'       => 0,

			// Malware signatures.
			'sig_enabled'         => 1,
			'sig_auto_update'     => 1,

			// Log.
			'log_retention_days'  => 90,

			// Notifications.
			'weekly_digest'       => 0,
			'notify_email'        => '',
			'notify_events'       => array( 'lockout', 'admin_blocked', 'file_changes', 'plugin_change', 'admin_new_ip', 'user_created', 'critical_option' ),
		);
	}

	public static function all() {
		if ( null === self::$cache ) {
			$saved       = get_option( self::OPTION, array() );
			self::$cache = wp_parse_args( is_array( $saved ) ? $saved : array(), self::defaults() );
		}
		return self::$cache;
	}

	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	public static function update( array $values ) {
		$all = array_merge( self::all(), $values );
		update_option( self::OPTION, $all, true );
		self::$cache = $all;
	}

	public static function flush_cache() {
		self::$cache = null;
	}

	/**
	 * Allowed administrator IDs. A constant in wp-config.php wins over the database,
	 * so an attacker who can only write to the database cannot add themselves.
	 *
	 * @return int[]
	 */
	public static function allowed_admins() {
		if ( defined( 'NFP_LG_ALLOWED_ADMINS' ) && NFP_LG_ALLOWED_ADMINS ) {
			$ids = is_array( NFP_LG_ALLOWED_ADMINS ) ? NFP_LG_ALLOWED_ADMINS : explode( ',', (string) NFP_LG_ALLOWED_ADMINS );
		} else {
			$ids = (array) self::get( 'allowed_admins' );
		}
		return array_values( array_unique( array_filter( array_map( 'absint', $ids ) ) ) );
	}

	public static function allowed_admins_locked() {
		return defined( 'NFP_LG_ALLOWED_ADMINS' ) && NFP_LG_ALLOWED_ADMINS;
	}

	public static function notify_email() {
		$email = self::get( 'notify_email' );
		return is_email( $email ) ? $email : get_option( 'admin_email' );
	}
}
