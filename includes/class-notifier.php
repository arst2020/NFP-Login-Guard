<?php
/**
 * Alerts: e-mail plus a notice inside the WordPress admin.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Notifier {

	const ALERTS_OPTION = 'nfp_lg_alerts';
	const MAX_ALERTS    = 30;

	public static function event_labels() {
		return array(
			'lockout'       => __( 'An IP address was locked out', 'nfp-login-guard' ),
			'admin_blocked' => __( 'An unknown administrator was blocked', 'nfp-login-guard' ),
			'user_created'  => __( 'A new user account was created', 'nfp-login-guard' ),
			'critical_option' => __( 'A critical site setting was changed (registration, default role, admin e-mail, site URL)', 'nfp-login-guard' ),
			'admin_new_ip'  => __( 'An administrator logged in from a new IP', 'nfp-login-guard' ),
			'plugin_change' => __( 'A plugin or theme was installed, activated or edited', 'nfp-login-guard' ),
			'file_changes'  => __( 'The file scan found changes', 'nfp-login-guard' ),
		);
	}

	/**
	 * Raise an alert. The admin notice is always added; e-mail only for the
	 * events chosen in the settings, and at most once per throttle key every 10 minutes.
	 *
	 * @param string $type     One of event_labels() keys.
	 * @param string $subject  Short line.
	 * @param string $body     Plain text details.
	 * @param string $throttle Optional key; repeated alerts with the same key are not e-mailed again for 10 minutes.
	 */
	public static function alert( $type, $subject, $body, $throttle = '' ) {
		self::add_panel_alert( $type, $subject );

		$events = (array) NFP_LG_Settings::get( 'notify_events' );
		if ( ! in_array( $type, $events, true ) ) {
			return;
		}

		if ( $throttle ) {
			$key = 'nfp_lg_mail_' . md5( $type . '|' . $throttle );
			if ( get_transient( $key ) ) {
				return;
			}
			set_transient( $key, 1, 10 * MINUTE_IN_SECONDS );
		}

		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$lines = array(
			$body,
			'',
			sprintf( /* translators: %s: site URL */ __( 'Site: %s', 'nfp-login-guard' ), home_url( '/' ) ),
			sprintf( /* translators: %s: IP address */ __( 'Request IP: %s', 'nfp-login-guard' ), NFP_LG_Utils::client_ip() ),
			sprintf( /* translators: %s: date */ __( 'Time (UTC): %s', 'nfp-login-guard' ), gmdate( 'Y-m-d H:i:s' ) ),
			'',
			sprintf( /* translators: %s: admin URL */ __( 'Security log: %s', 'nfp-login-guard' ), admin_url( 'admin.php?page=nfp-login-guard&tab=log' ) ),
		);

		wp_mail(
			NFP_LG_Settings::notify_email(),
			sprintf( '[%s] %s', $site, $subject ),
			implode( "\n", $lines )
		);
	}

	private static function add_panel_alert( $type, $subject ) {
		$alerts = get_option( self::ALERTS_OPTION, array() );
		if ( ! is_array( $alerts ) ) {
			$alerts = array();
		}
		array_unshift(
			$alerts,
			array(
				'type'    => $type,
				'subject' => $subject,
				'time'    => time(),
			)
		);
		update_option( self::ALERTS_OPTION, array_slice( $alerts, 0, self::MAX_ALERTS ), false );
	}

	/** Weekly summary e-mail (opt-in). */
	public static function weekly_digest() {
		global $wpdb;
		if ( ! NFP_LG_Settings::get( 'weekly_digest' ) ) {
			return;
		}
		$table  = NFP_LG_Logger::table();
		$since  = gmdate( 'Y-m-d H:i:s', time() - WEEK_IN_SECONDS );
		$counts = $wpdb->get_results( $wpdb->prepare( "SELECT event, COUNT(*) AS n FROM {$table} WHERE created_gmt >= %s GROUP BY event", $since ), OBJECT_K ); // phpcs:ignore WordPress.DB
		$n      = function ( $e ) use ( $counts ) {
			return isset( $counts[ $e ] ) ? (int) $counts[ $e ]->n : 0;
		};
		$report = NFP_LG_File_Monitor::report();
		$sus    = $report ? count( NFP_LG_File_Monitor::suspect_files( $report ) ) : 0;
		$health = class_exists( 'NFP_LG_Admin_Page' ) ? NFP_LG_Admin_Page::health() : null;

		$lines = array(
			/* translators: %d: count */
			sprintf( __( 'Attacks blocked by the firewall: %d', 'nfp-login-guard' ), $n( 'waf_blocked' ) ),
			/* translators: %d: count */
			sprintf( __( 'Requests the firewall would have blocked (learning mode): %d', 'nfp-login-guard' ), $n( 'waf_logged' ) ),
			/* translators: %d: count */
			sprintf( __( 'Failed logins: %d', 'nfp-login-guard' ), $n( 'login_failed' ) ),
			/* translators: %d: count */
			sprintf( __( 'IP lockouts: %d', 'nfp-login-guard' ), $n( 'lockout' ) ),
			/* translators: %d: count */
			sprintf( __( 'Unknown administrators blocked: %d', 'nfp-login-guard' ), $n( 'admin_blocked' ) ),
			/* translators: %d: count */
			sprintf( __( 'Suspicious files in the last scan: %d', 'nfp-login-guard' ), $sus ),
		);
		if ( $health ) {
			/* translators: %d: score */
			$lines[] = sprintf( __( 'Security score: %d / 100', 'nfp-login-guard' ), $health['score'] );
			foreach ( array_slice( $health['items'], 0, 5 ) as $it ) {
				$lines[] = '- ' . $it[1];
			}
		}
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail(
			NFP_LG_Settings::notify_email(),
			sprintf( '[%s] %s', $site, __( 'Weekly security summary', 'nfp-login-guard' ) ),
			implode( "\n", $lines ) . "\n\n" . admin_url( 'admin.php?page=nfp-login-guard' )
		);
	}

	public static function panel_alerts() {
		$alerts = get_option( self::ALERTS_OPTION, array() );
		return is_array( $alerts ) ? $alerts : array();
	}

	public static function clear_panel_alerts() {
		update_option( self::ALERTS_OPTION, array(), false );
	}
}
