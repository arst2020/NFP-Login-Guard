<?php
/**
 * Limits failed login attempts per IP, with a longer lockout for repeat offenders.
 * Covers wp-login.php, XML-RPC, application passwords and any form that calls wp_authenticate().
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Limit_Login {

	const LOCKOUTS_OPTION = 'nfp_lg_lockouts';
	const ERROR_CODE      = 'nfp_lg_locked';

	public function __construct() {
		if ( ! NFP_LG_Settings::get( 'limit_enabled' ) ) {
			return;
		}
		// Late priority so core password checking cannot override the lockout.
		add_filter( 'authenticate', array( $this, 'authenticate' ), 99, 3 );
		add_action( 'wp_login_failed', array( $this, 'login_failed' ), 10, 2 );
		add_action( 'wp_login', array( $this, 'login_success' ), 5, 2 );
		add_filter( 'shake_error_codes', array( $this, 'shake' ) );
	}

	private static function key( $prefix, $ip ) {
		return 'nfp_lg_' . $prefix . '_' . md5( $ip );
	}

	/**
	 * @return array ip => array( until, long, username, count )
	 */
	public static function lockouts() {
		$list = get_option( self::LOCKOUTS_OPTION, array() );
		if ( ! is_array( $list ) ) {
			$list = array();
		}
		$now     = time();
		$changed = false;
		foreach ( $list as $ip => $row ) {
			if ( empty( $row['until'] ) || $row['until'] < $now ) {
				unset( $list[ $ip ] );
				$changed = true;
			}
		}
		if ( $changed ) {
			update_option( self::LOCKOUTS_OPTION, $list, false );
		}
		return $list;
	}

	public static function is_locked( $ip ) {
		$list = self::lockouts();
		return isset( $list[ $ip ] ) ? (int) $list[ $ip ]['until'] : 0;
	}

	public static function unlock( $ip ) {
		$list = self::lockouts();
		unset( $list[ $ip ] );
		update_option( self::LOCKOUTS_OPTION, $list, false );
		delete_transient( self::key( 'att', $ip ) );
		delete_transient( self::key( 'lc', $ip ) );
	}

	public function authenticate( $user, $username, $password ) {
		$ip = NFP_LG_Utils::client_ip();
		if ( NFP_LG_Utils::is_whitelisted( $ip ) ) {
			return $user;
		}
		$until = self::is_locked( $ip );
		if ( $until ) {
			$minutes = max( 1, (int) ceil( ( $until - time() ) / 60 ) );
			return new WP_Error(
				self::ERROR_CODE,
				sprintf(
					/* translators: %d: minutes */
					_n( 'Too many failed login attempts. Please try again in %d minute.', 'Too many failed login attempts. Please try again in %d minutes.', $minutes, 'nfp-login-guard' ),
					$minutes
				)
			);
		}
		return $user;
	}

	public function login_failed( $username, $error = null ) {
		$ip = NFP_LG_Utils::client_ip();

		if ( $error instanceof WP_Error && self::ERROR_CODE === $error->get_error_code() ) {
			return; // Already locked, do not count again.
		}

		NFP_LG_Logger::log(
			'login_failed',
			/* translators: %s: username */
			sprintf( __( 'Failed login for username "%s".', 'nfp-login-guard' ), $username ),
			NFP_LG_Logger::WARNING,
			array( 'reason' => self::reason( $error ) ),
			0,
			$username
		);

		if ( NFP_LG_Utils::is_whitelisted( $ip ) ) {
			return;
		}

		$window   = max( 1, (int) NFP_LG_Settings::get( 'attempt_window' ) ) * MINUTE_IN_SECONDS;
		$attempts = get_transient( self::key( 'att', $ip ) );
		$attempts = is_array( $attempts ) ? $attempts : array( 'count' => 0 );
		$attempts['count']++;
		set_transient( self::key( 'att', $ip ), $attempts, $window );

		if ( $attempts['count'] < max( 1, (int) NFP_LG_Settings::get( 'max_attempts' ) ) ) {
			return;
		}

		// Lock out.
		delete_transient( self::key( 'att', $ip ) );
		$lockout_count = (int) get_transient( self::key( 'lc', $ip ) ) + 1;
		set_transient( self::key( 'lc', $ip ), $lockout_count, DAY_IN_SECONDS );

		$long = $lockout_count >= max( 1, (int) NFP_LG_Settings::get( 'max_lockouts' ) );
		$secs = $long
			? max( 1, (int) NFP_LG_Settings::get( 'long_lockout_hours' ) ) * HOUR_IN_SECONDS
			: max( 1, (int) NFP_LG_Settings::get( 'lockout_minutes' ) ) * MINUTE_IN_SECONDS;

		$list        = self::lockouts();
		$list[ $ip ] = array(
			'until'    => time() + $secs,
			'long'     => $long,
			'username' => substr( (string) $username, 0, 60 ),
			'count'    => $lockout_count,
		);
		update_option( self::LOCKOUTS_OPTION, $list, false );

		$msg = sprintf(
			/* translators: 1: IP, 2: minutes, 3: username */
			__( 'IP %1$s locked out for %2$d minutes after repeated failed logins (last username tried: "%3$s").', 'nfp-login-guard' ),
			$ip,
			(int) round( $secs / 60 ),
			$username
		);
		NFP_LG_Logger::log( 'lockout', $msg, $long ? NFP_LG_Logger::CRITICAL : NFP_LG_Logger::WARNING, array( 'long' => $long ), 0, $username );
		NFP_LG_Notifier::alert( 'lockout', __( 'Login lockout', 'nfp-login-guard' ), $msg, $ip );
	}

	private static function reason( $error ) {
		if ( ! $error instanceof WP_Error ) {
			return '';
		}
		$data = $error->get_error_data();
		if ( 'nfp_lg_invalid' === $error->get_error_code() && is_array( $data ) && ! empty( $data['original'] ) ) {
			return $data['original'];
		}
		return $error->get_error_code();
	}

	public function login_success( $user_login, $user ) {
		delete_transient( self::key( 'att', NFP_LG_Utils::client_ip() ) );
	}

	public function shake( $codes ) {
		$codes[] = self::ERROR_CODE;
		return $codes;
	}
}
