<?php
/**
 * Moves wp-login.php to a secret slug and hides wp-admin from visitors who are not logged in.
 *
 * Emergency switch: define( 'NFP_LG_DISABLE_LOGIN_URL', true ); in wp-config.php.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Login_URL {

	/** @var bool Request went to wp-login.php directly. */
	private $blocked_login_php = false;

	/** @var bool Request went to the secret slug. */
	private $serve_login = false;

	public static function reserved_slugs() {
		return array( 'wp-login', 'wp-login.php', 'wp-admin', 'admin', 'login', 'dashboard', 'wp-content', 'wp-includes', 'wp-json', 'feed', 'xmlrpc', 'xmlrpc.php', 'wp-signup', 'wp-register' );
	}

	public static function active() {
		if ( defined( 'NFP_LG_DISABLE_LOGIN_URL' ) && NFP_LG_DISABLE_LOGIN_URL ) {
			return false;
		}
		if ( is_multisite() ) {
			return false; // Not supported on multisite.
		}
		return (bool) NFP_LG_Settings::get( 'login_url_enabled' ) && '' !== self::slug();
	}

	public static function slug() {
		return sanitize_title_with_dashes( (string) NFP_LG_Settings::get( 'login_slug' ) );
	}

	public static function login_url( $scheme = null ) {
		$home = home_url( '/', $scheme );
		if ( get_option( 'permalink_structure' ) ) {
			return user_trailingslashit( $home . self::slug() );
		}
		return $home . '?' . self::slug();
	}

	public function __construct() {
		if ( ! self::active() ) {
			return;
		}
		add_action( 'plugins_loaded', array( $this, 'parse_request' ), 1 );
		add_action( 'wp_loaded', array( $this, 'route' ), 1 );

		add_filter( 'site_url', array( $this, 'filter_site_url' ), 100, 4 );
		add_filter( 'network_site_url', array( $this, 'filter_network_site_url' ), 100, 3 );
		add_filter( 'wp_redirect', array( $this, 'filter_redirect' ), 100, 2 );

		// /login, /admin, /dashboard would otherwise redirect to the real login page.
		remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
	}

	private function request_path() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? rawurldecode( wp_unslash( $_SERVER['REQUEST_URI'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		return array( $uri, untrailingslashit( $path ) );
	}

	public function parse_request() {
		list( $uri, $path ) = $this->request_path();

		$home_path = untrailingslashit( (string) wp_parse_url( home_url(), PHP_URL_PATH ) );
		$site_path = untrailingslashit( (string) wp_parse_url( site_url(), PHP_URL_PATH ) );
		$slug      = self::slug();

		$is_login_php = ( false !== stripos( $path, 'wp-login.php' ) ) || $path === $site_path . '/wp-login';

		if ( $is_login_php && ! is_admin() ) {
			// Password-protected posts post to wp-login.php?action=postpass; keep that working.
			if ( isset( $_GET['action'] ) && 'postpass' === $_GET['action'] ) { // phpcs:ignore WordPress.Security.NonceVerification
				return;
			}
			$this->blocked_login_php = true;
			return;
		}

		if ( false !== stripos( $path, 'wp-register.php' ) || false !== stripos( $path, 'wp-signup.php' ) ) {
			$this->blocked_login_php = true;
			return;
		}

		$slug_path_match = ( $path === $home_path . '/' . $slug );
		$slug_query      = ! get_option( 'permalink_structure' ) && isset( $_GET[ $slug ] ) && '' === $_GET[ $slug ]; // phpcs:ignore WordPress.Security.NonceVerification

		if ( $slug_path_match || $slug_query ) {
			$this->serve_login = true;
			$GLOBALS['pagenow'] = 'wp-login.php'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride
		}
	}

	public function route() {
		global $pagenow;

		if ( $this->blocked_login_php ) {
			NFP_LG_Hardening::count_blocked( 'login_php' );
			$this->block();
		}

		if ( is_admin() && ! is_user_logged_in() && ! wp_doing_ajax() && ! wp_doing_cron()
			&& ! in_array( $pagenow, array( 'admin-post.php' ), true ) ) {
			NFP_LG_Hardening::count_blocked( 'wp_admin' );
			$this->block();
		}

		if ( $this->serve_login ) {
			$req_action = isset( $_REQUEST['action'] ) ? sanitize_key( $_REQUEST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification
			if ( is_user_logged_in() && '' === $req_action &&empty( $_REQUEST['interim-login'] ) && empty( $_REQUEST['reauth'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification
				wp_safe_redirect( admin_url() );
				exit;
			}
			// wp-login.php writes these at file scope and reads them as globals.
			global $error, $interim_login, $action, $user_login, $user_email, $errors, $redirect_to;
			require_once ABSPATH . 'wp-login.php';
			exit;
		}
	}

	private function block() {
		if ( 'home' === NFP_LG_Settings::get( 'blocked_behavior' ) ) {
			wp_safe_redirect( home_url( '/' ) );
			exit;
		}
		status_header( 404 );
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>';
		exit;
	}

	public function filter_site_url( $url, $path, $scheme, $blog_id = null ) {
		return $this->replace_login_php( $url, $scheme );
	}

	public function filter_network_site_url( $url, $path, $scheme ) {
		return $this->replace_login_php( $url, $scheme );
	}

	public function filter_redirect( $location, $status ) {
		return $this->replace_login_php( $location );
	}

	private function replace_login_php( $url, $scheme = null ) {
		if ( ! is_string( $url ) || false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}
		if ( false !== strpos( $url, 'action=postpass' ) ) {
			return $url;
		}
		// Only rewrite our own site's login URL, not links to other sites.
		$host = wp_parse_url( $url, PHP_URL_HOST );
		if ( $host && wp_parse_url( home_url(), PHP_URL_HOST ) !== $host ) {
			return $url;
		}
		if ( is_ssl() ) {
			$scheme = 'https';
		}

		$parts = explode( '?', $url, 2 );
		$new   = self::login_url( in_array( $scheme, array( 'http', 'https' ), true ) ? $scheme : null );
		if ( empty( $parts[1] ) ) {
			return $new;
		}
		parse_str( $parts[1], $args );
		foreach ( $args as $k => $v ) {
			if ( is_scalar( $v ) ) {
				$args[ $k ] = rawurlencode( (string) $v );
			}
		}
		return add_query_arg( $args, $new );
	}
}
