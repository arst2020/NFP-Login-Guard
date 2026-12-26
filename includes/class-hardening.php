<?php
/**
 * XML-RPC off, user enumeration blocked, generic login errors.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Hardening {

	const STATS_OPTION = 'nfp_lg_block_stats';

	public function __construct() {
		// Code editor off without touching wp-config.php (a constant there wins either way).
		if ( NFP_LG_Settings::get( 'disable_file_edit' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true );
		}

		if ( NFP_LG_Settings::get( 'disable_xmlrpc' ) ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', 9999 );
			add_filter( 'wp_headers', array( $this, 'remove_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', 9999 );
			remove_action( 'wp_head', 'rsd_link' );
			add_action( 'plugins_loaded', array( $this, 'block_xmlrpc_request' ), 1 );
		}

		if ( NFP_LG_Settings::get( 'block_enumeration' ) ) {
			add_action( 'parse_request', array( $this, 'block_author_query' ), 1 );
			add_filter( 'rest_endpoints', array( $this, 'filter_rest_endpoints' ) );
			add_filter( 'oembed_response_data', array( $this, 'filter_oembed' ) );
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'filter_sitemaps' ), 10, 2 );
			add_filter( 'author_link', array( $this, 'filter_author_link' ), 99 );
		}

		if ( NFP_LG_Settings::get( 'generic_login_error' ) ) {
			add_filter( 'authenticate', array( $this, 'generic_error' ), 100, 3 );
		}
	}

	/* XML-RPC ----------------------------------------------------------- */

	public function block_xmlrpc_request() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			self::count_blocked( 'xmlrpc' );
			status_header( 403 );
			header( 'Content-Type: text/plain; charset=utf-8' );
			echo 'XML-RPC services are disabled on this site.';
			exit;
		}
	}

	public function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/* User enumeration -------------------------------------------------- */

	public function block_author_query( $wp ) {
		if ( is_user_logged_in() ) {
			return;
		}
		// ?author=1 redirects to /author/username/ and reveals the login name.
		if ( isset( $_GET['author'] ) || ! empty( $wp->query_vars['author'] ) || ! empty( $wp->query_vars['author_name'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
			self::count_blocked( 'author_scan' );
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	public function filter_rest_endpoints( $endpoints ) {
		if ( current_user_can( 'list_users' ) ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( preg_match( '#^/wp/v2/users(/|$)#', $route ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	public function filter_oembed( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	public function filter_sitemaps( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	public function filter_author_link( $link ) {
		return is_user_logged_in() ? $link : home_url( '/' );
	}

	/* Login errors ------------------------------------------------------ */

	/**
	 * "Unknown username" vs "wrong password" tells an attacker which usernames exist.
	 */
	public function generic_error( $user, $username, $password ) {
		if ( ! is_wp_error( $user ) ) {
			return $user;
		}
		$codes = array( 'invalid_username', 'invalid_email', 'incorrect_password', 'empty_username', 'empty_password' );
		$code  = $user->get_error_code();
		if ( in_array( $code, array( 'empty_username', 'empty_password' ), true ) ) {
			return $user; // Not a real attempt; keep core message and behaviour.
		}
		if ( in_array( $code, $codes, true ) ) {
			return new WP_Error(
				'nfp_lg_invalid',
				'<strong>' . __( 'Error:', 'nfp-login-guard' ) . '</strong> ' . __( 'The username or password is incorrect.', 'nfp-login-guard' ),
				array( 'original' => $code )
			);
		}
		return $user;
	}

	/* Counters (blocked requests are counted, not logged one by one) ---- */

	public static function count_blocked( $type ) {
		$stats = get_option( self::STATS_OPTION, array() );
		if ( ! is_array( $stats ) ) {
			$stats = array();
		}
		$day = gmdate( 'Y-m-d' );
		if ( ! isset( $stats[ $day ] ) ) {
			$stats[ $day ] = array();
			// Keep 30 days.
			krsort( $stats );
			$stats = array_slice( $stats, 0, 30, true );
		}
		$stats[ $day ][ $type ] = isset( $stats[ $day ][ $type ] ) ? $stats[ $day ][ $type ] + 1 : 1;
		update_option( self::STATS_OPTION, $stats, false );
	}

	public static function stats() {
		$stats = get_option( self::STATS_OPTION, array() );
		return is_array( $stats ) ? $stats : array();
	}
}
