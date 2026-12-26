<?php
/**
 * Firewall, WordPress side: writes the engine's config, installs the auto_prepend_file
 * loader, sets the admin bypass cookie, counts 404 floods and imports the block log.
 *
 * The engine itself (waf/engine.php) runs before WordPress and never touches the database.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Firewall {

	const LOADER   = 'nfp-lg-waf.php';
	const MARKER   = 'NFP Login Guard WAF';
	const IMPORTED = 'nfp_lg_waf_import';
	const STATS    = 'nfp_lg_waf_stats';

	public function __construct() {
		add_action( 'update_option_' . NFP_LG_Settings::OPTION, array( __CLASS__, 'write_config' ) );
		add_action( 'add_option_' . NFP_LG_Settings::OPTION, array( __CLASS__, 'write_config' ) );
		add_action( 'set_logged_in_cookie', array( $this, 'on_logged_in_cookie' ), 10, 6 );
		add_action( 'clear_auth_cookie', array( $this, 'clear_cookie' ) );
		add_action( 'init', array( $this, 'refresh_cookie' ), 20 );
		add_action( 'template_redirect', array( $this, 'count_404' ), 99 );
		add_action( 'nfp_lg_hourly', array( __CLASS__, 'import_log' ) );
	}

	/* ---------------------------------------------------------------------
	 * Data folder
	 * ------------------------------------------------------------------- */

	public static function data_dir() {
		$dir = trailingslashit( WP_CONTENT_DIR ) . 'nfp-lg-data/';
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$guards = array(
			'.htaccess'  => "Require all denied\nDeny from all\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
			'web.config' => '<?xml version="1.0"?><configuration><system.webServer><authorization><deny users="*" /></authorization></system.webServer></configuration>',
		);
		foreach ( $guards as $f => $c ) {
			if ( ! file_exists( $dir . $f ) ) {
				file_put_contents( $dir . $f, $c ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
		}
		return $dir;
	}

	public static function waf_dir() {
		$dir = self::data_dir() . 'waf/';
		foreach ( array( '', 'rate', 'hits', 'blocks', 'log' ) as $sub ) {
			if ( ! is_dir( $dir . $sub ) ) {
				wp_mkdir_p( $dir . $sub );
			}
		}
		if ( ! file_exists( $dir . 'index.php' ) ) {
			file_put_contents( $dir . 'index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		return $dir;
	}

	/* ---------------------------------------------------------------------
	 * Config for the engine
	 * ------------------------------------------------------------------- */

	public static function secret() {
		$s = NFP_LG_Settings::get( 'waf_secret' );
		if ( ! $s ) {
			$s = wp_generate_password( 48, false );
			NFP_LG_Settings::update( array( 'waf_secret' => $s ) );
		}
		return $s;
	}

	private static function lines( $text ) {
		return array_values( array_filter( array_map( 'trim', preg_split( '/[\r\n,]+/', (string) $text ) ) ) );
	}

	public static function config() {
		$uploads = wp_upload_dir( null, false );
		$mode    = NFP_LG_Settings::get( 'waf_mode' );
		return array(
			'mode'                  => in_array( $mode, array( 'off', 'learning', 'protect' ), true ) ? $mode : 'off',
			'groups'                => array_values( (array) NFP_LG_Settings::get( 'waf_groups' ) ),
			'block_generic_clients' => (int) NFP_LG_Settings::get( 'waf_generic_clients' ),
			'rate_limit'            => (int) NFP_LG_Settings::get( 'waf_rate_limit' ),
			'rate_block_min'        => (int) NFP_LG_Settings::get( 'waf_rate_block_min' ),
			'autoblock_hits'        => (int) NFP_LG_Settings::get( 'waf_autoblock_hits' ),
			'autoblock_min'         => (int) NFP_LG_Settings::get( 'waf_autoblock_min' ),
			'ip_whitelist'          => NFP_LG_Utils::parse_ip_list( NFP_LG_Settings::get( 'ip_whitelist' ) ),
			'ip_blacklist'          => NFP_LG_Utils::parse_ip_list( NFP_LG_Settings::get( 'waf_blacklist' ) ),
			'countries'             => array_values( array_filter( array_map( 'strtoupper', self::lines( NFP_LG_Settings::get( 'waf_countries' ) ) ), function ( $c ) {
				return (bool) preg_match( '/^[A-Z]{2}$/', $c );
			} ) ),
			'ip_source'             => NFP_LG_Settings::get( 'ip_source' ),
			'secret'                => self::secret(),
			'exceptions'            => array_values( (array) NFP_LG_Settings::get( 'waf_exceptions' ) ),
			'uploads_path'          => wp_normalize_path( $uploads['basedir'] ),
		);
	}

	/** Atomic write of wp-content/nfp-lg-data/waf/config.php. */
	/**
	 * The mode the engine actually runs with (read from its config file), or '' if unreadable.
	 */
	public static function engine_mode() {
		$file = self::waf_dir() . 'config.php';
		if ( ! is_readable( $file ) ) {
			return '';
		}
		$cfg = include $file;
		return is_array( $cfg ) && isset( $cfg['mode'] ) ? (string) $cfg['mode'] : '';
	}

	public static function write_config() {
		NFP_LG_Settings::flush_cache();
		$file = self::waf_dir() . 'config.php';
		$php  = "<?php\n// Written by NFP Login Guard. Do not edit: change the settings in WordPress instead.\nreturn " . var_export( self::config(), true ) . ";\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		$tmp  = $file . '.' . wp_generate_password( 6, false ) . '.tmp';
		if ( false !== file_put_contents( $tmp, $php, LOCK_EX ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
			@rename( $tmp, $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( function_exists( 'opcache_invalidate' ) ) {
				@opcache_invalidate( $file, true ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			}
		}
	}

	/* ---------------------------------------------------------------------
	 * auto_prepend_file loader
	 * ------------------------------------------------------------------- */

	public static function loader_path() {
		return ABSPATH . self::LOADER;
	}

	/** Is the firewall running before WordPress in this request? */
	public static function prepend_active() {
		return defined( 'NFP_LG_WAF_LOADED' ) && 'prepend' === NFP_LG_WAF_LOADED;
	}

	public static function running_mode() {
		if ( ! defined( 'NFP_LG_WAF_LOADED' ) ) {
			return 'none';
		}
		return NFP_LG_WAF_LOADED;
	}

	/** apache | litespeed | fpm | other */
	public static function server_kind() {
		$sapi = PHP_SAPI;
		if ( 'apache2handler' === $sapi ) {
			return 'apache';
		}
		if ( 0 === strpos( $sapi, 'litespeed' ) ) {
			return 'litespeed';
		}
		if ( in_array( $sapi, array( 'cgi-fcgi', 'fpm-fcgi', 'cgi' ), true ) ) {
			return 'fpm';
		}
		return 'other';
	}

	/** Prepend file configured by someone else (e.g. Wordfence), which we keep running. */
	public static function previous_prepend() {
		$saved = NFP_LG_Settings::get( 'waf_chain' );
		$cur   = (string) ini_get( 'auto_prepend_file' );
		if ( $cur && basename( $cur ) !== self::LOADER && is_file( $cur ) ) {
			return $cur;
		}
		return ( $saved && is_file( $saved ) ) ? $saved : '';
	}

	private static function loader_code( $chain ) {
		$boot = wp_normalize_path( NFP_LG_DIR . 'waf/bootstrap.php' );
		$data = wp_normalize_path( self::data_dir() . 'waf/' );
		$code  = "<?php\n";
		$code .= "// NFP Login Guard firewall loader. Before deleting this file, make sure\n";
		$code .= "// auto_prepend_file (in .user.ini, .htaccess or php.ini) no longer points to it.\n";
		$code .= 'if ( file_exists( ' . var_export( $boot, true ) . " ) ) {\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		$code .= "\tif ( ! defined( 'NFP_LG_WAF_DATA' ) ) {\n\t\tdefine( 'NFP_LG_WAF_DATA', " . var_export( $data, true ) . " );\n\t}\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		$code .= "\tinclude_once " . var_export( $boot, true ) . ";\n}\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		if ( $chain ) {
			$code .= "// Previous auto_prepend_file, kept working:\n";
			$code .= 'if ( file_exists( ' . var_export( $chain, true ) . ' ) ) {' . "\n\tinclude_once " . var_export( $chain, true ) . ";\n}\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		}
		return $code;
	}

	/** The lines a host's php.ini / nginx / panel needs, for manual setup. */
	public static function manual_line() {
		return "auto_prepend_file = '" . wp_normalize_path( self::loader_path() ) . "'";
	}

	/**
	 * @return true|WP_Error
	 */
	public static function install() {
		$chain = self::previous_prepend();
		NFP_LG_Settings::update( array( 'waf_chain' => $chain ) );
		self::write_config();

		if ( false === file_put_contents( self::loader_path(), self::loader_code( $chain ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
			return new WP_Error( 'nfp_lg_waf', __( 'Could not write the loader file in the site root. Check file permissions.', 'nfp-login-guard' ) );
		}

		$path = wp_normalize_path( self::loader_path() );
		$kind = self::server_kind();
		$ok   = false;

		if ( in_array( $kind, array( 'apache', 'litespeed' ), true ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
			$lines = array(
				'<IfModule mod_php5.c>',
				"\tphp_value auto_prepend_file '" . $path . "'",
				'</IfModule>',
				'<IfModule mod_php7.c>',
				"\tphp_value auto_prepend_file '" . $path . "'",
				'</IfModule>',
				'<IfModule mod_php.c>',
				"\tphp_value auto_prepend_file '" . $path . "'",
				'</IfModule>',
				'<IfModule LiteSpeed>',
				"\tphp_value auto_prepend_file '" . $path . "'",
				'</IfModule>',
			);
			$ok = insert_with_markers( ABSPATH . '.htaccess', self::MARKER, $lines );
		}
		if ( in_array( $kind, array( 'fpm', 'litespeed', 'other' ), true ) ) {
			$ok = self::write_user_ini( array( "auto_prepend_file = '" . $path . "'" ) ) || $ok;
		}
		if ( ! $ok ) {
			return new WP_Error( 'nfp_lg_waf', __( 'Could not write .htaccess or .user.ini. Add the line shown below to your PHP settings manually.', 'nfp-login-guard' ) );
		}
		NFP_LG_Settings::update( array( 'waf_installed' => time() ) );
		NFP_LG_Logger::log( 'waf_install', __( 'Firewall loader installed (auto_prepend_file).', 'nfp-login-guard' ), NFP_LG_Logger::WARNING, array( 'server' => $kind, 'chain' => $chain ) );
		return true;
	}

	/**
	 * Remove our auto_prepend_file lines. The loader file stays: PHP may cache .user.ini
	 * for a few minutes and would fail if the file it points to were gone.
	 */
	public static function uninstall() {
		if ( is_file( ABSPATH . '.htaccess' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
			insert_with_markers( ABSPATH . '.htaccess', self::MARKER, array() );
		}
		self::write_user_ini( array() );
		// Loader keeps the chained prepend (e.g. Wordfence) working but skips our engine.
		$chain = NFP_LG_Settings::get( 'waf_chain' );
		$code  = "<?php\n// NFP Login Guard firewall loader (firewall removed). Safe to delete once no auto_prepend_file points here.\n";
		if ( $chain ) {
			$code .= 'if ( file_exists( ' . var_export( $chain, true ) . ' ) ) { include_once ' . var_export( $chain, true ) . "; }\n"; // phpcs:ignore WordPress.PHP.DevelopmentFunctions
		}
		if ( is_file( self::loader_path() ) ) {
			file_put_contents( self::loader_path(), $code ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		NFP_LG_Settings::update( array( 'waf_installed' => 0 ) );
		NFP_LG_Logger::log( 'waf_uninstall', __( 'Firewall loader removed.', 'nfp-login-guard' ), NFP_LG_Logger::WARNING );
	}

	/** Replace our marked block in .user.ini (ini comments use ;). */
	private static function write_user_ini( array $lines ) {
		$file    = ABSPATH . '.user.ini';
		$content = is_file( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions
		$content = preg_replace( '/\n?; BEGIN ' . preg_quote( self::MARKER, '/' ) . '.*?; END ' . preg_quote( self::MARKER, '/' ) . "\n?/s", "\n", $content );
		$content = rtrim( (string) $content );
		if ( $lines ) {
			// Our block goes last so it wins over an earlier auto_prepend_file line (that one is chained).
			$content .= ( '' === $content ? '' : "\n\n" ) . '; BEGIN ' . self::MARKER . "\n" . implode( "\n", $lines ) . "\n; END " . self::MARKER . "\n";
		} elseif ( '' !== $content ) {
			$content .= "\n";
		}
		if ( '' === $content && ! is_file( $file ) ) {
			return true;
		}
		return false !== file_put_contents( $file, $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	}

	/* ---------------------------------------------------------------------
	 * Bypass cookie for people who legitimately post HTML/code
	 * ------------------------------------------------------------------- */

	private static function bypass_level( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return '';
		}
		if ( user_can( $user, 'manage_options' ) && NFP_LG_Admin_Guard::is_trusted( $user_id ) ) {
			return 'full';
		}
		if ( user_can( $user, 'unfiltered_html' ) ) {
			return 'xss';
		}
		return '';
	}

	private static function cookie_value( $user_id, $expires, $level ) {
		$payload = $user_id . '|' . $expires . '|' . $level;
		return $payload . '|' . hash_hmac( 'sha256', $payload, self::secret() );
	}

	private static function send_cookie( $value, $expires ) {
		if ( headers_sent() ) {
			return;
		}
		setcookie(
			'nfp_lg_waf',
			$value,
			array(
				'expires'  => $expires,
				'path'     => '/',
				'domain'   => defined( 'COOKIE_DOMAIN' ) && COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	public function on_logged_in_cookie( $cookie, $expire, $expiration, $user_id, $scheme = '', $token = '' ) {
		$level = self::bypass_level( $user_id );
		if ( $level ) {
			self::send_cookie( self::cookie_value( $user_id, $expiration, $level ), $expire );
		}
	}

	public function clear_cookie() {
		self::send_cookie( '', time() - YEAR_IN_SECONDS );
	}

	/** Existing sessions (logged in before 2.0) get their cookie on the next page. */
	public function refresh_cookie() {
		if ( ! is_user_logged_in() || ! empty( $_COOKIE['nfp_lg_waf'] ) ) {
			return;
		}
		$uid   = get_current_user_id();
		$level = self::bypass_level( $uid );
		if ( $level ) {
			$exp = time() + 2 * DAY_IN_SECONDS;
			self::send_cookie( self::cookie_value( $uid, $exp, $level ), $exp );
		}
	}

	/* ---------------------------------------------------------------------
	 * 404 flood (scanners guessing file names)
	 * ------------------------------------------------------------------- */

	public function count_404() {
		if ( ! is_404() || is_user_logged_in() || 'protect' !== NFP_LG_Settings::get( 'waf_mode' ) ) {
			return;
		}
		$limit = (int) NFP_LG_Settings::get( 'waf_404_limit' );
		$ip    = NFP_LG_Utils::client_ip();
		if ( $limit <= 0 || NFP_LG_Utils::is_whitelisted( $ip ) ) {
			return;
		}
		$key = 'nfp_lg_404_' . md5( $ip );
		$n   = (int) get_transient( $key ) + 1;
		set_transient( $key, $n, MINUTE_IN_SECONDS );
		if ( $n > $limit ) {
			self::block_ip( $ip, (int) NFP_LG_Settings::get( 'waf_autoblock_min' ), '404 flood' );
			delete_transient( $key );
			/* translators: 1: IP, 2: limit */
			NFP_LG_Logger::log( 'waf_404_flood', sprintf( __( 'IP %1$s blocked: more than %2$d "not found" pages in a minute (scanner).', 'nfp-login-guard' ), $ip, $limit ), NFP_LG_Logger::WARNING );
		}
	}

	/* ---------------------------------------------------------------------
	 * Blocks
	 * ------------------------------------------------------------------- */

	public static function block_ip( $ip, $minutes, $reason ) {
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}
		file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions
			self::waf_dir() . 'blocks/' . md5( $ip ),
			wp_json_encode(
				array(
					'ip'     => $ip,
					'until'  => time() + 60 * max( 1, $minutes ),
					'reason' => $reason,
				)
			),
			LOCK_EX
		);
	}

	public static function blocks() {
		$out = array();
		foreach ( (array) glob( self::waf_dir() . 'blocks/*' ) as $f ) {
			$d = json_decode( (string) file_get_contents( $f ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( ! is_array( $d ) || (int) $d['until'] < time() ) {
				@unlink( $f ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				continue;
			}
			$out[ $d['ip'] ] = $d;
		}
		return $out;
	}

	public static function unblock( $ip ) {
		@unlink( self::waf_dir() . 'blocks/' . md5( $ip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		@unlink( self::waf_dir() . 'hits/' . md5( $ip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		@unlink( self::waf_dir() . 'rate/' . md5( $ip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}

	/* ---------------------------------------------------------------------
	 * Log import (engine writes JSON lines; we move them into the security log)
	 * ------------------------------------------------------------------- */

	public static function import_log() {
		global $wpdb;
		$done  = get_option( self::IMPORTED, array() );
		$done  = is_array( $done ) ? $done : array();
		$stats = get_option( self::STATS, array() );
		$stats = is_array( $stats ) ? $stats : array();
		$table = NFP_LG_Logger::table();

		foreach ( (array) glob( self::waf_dir() . 'log/*.jsonl' ) as $file ) {
			$name   = basename( $file );
			$offset = isset( $done[ $name ] ) ? (int) $done[ $name ] : 0;
			$size   = filesize( $file );
			if ( $size <= $offset ) {
				if ( filemtime( $file ) < time() - 7 * DAY_IN_SECONDS ) {
					@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
					unset( $done[ $name ] );
				}
				continue;
			}
			$fh = fopen( $file, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			fseek( $fh, $offset );
			$count = 0;
			while ( ( $line = fgets( $fh ) ) !== false && $count < 5000 ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition
				if ( "\n" !== substr( $line, -1 ) ) {
					break; // Partial line still being written.
				}
				$offset += strlen( $line );
				$e       = json_decode( $line, true );
				if ( ! is_array( $e ) ) {
					continue;
				}
				$count++;
				$day = gmdate( 'Y-m-d', (int) $e['t'] );
				$stats[ $day ][ $e['rule'] ] = ( $stats[ $day ][ $e['rule'] ] ?? 0 ) + 1;
				$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
					$table,
					array(
						'created_gmt' => gmdate( 'Y-m-d H:i:s', (int) $e['t'] ),
						'event'       => 'blocked' === $e['action'] ? 'waf_blocked' : 'waf_logged',
						'severity'    => 'blocked' === $e['action'] ? 'warning' : 'info',
						'user_id'     => 0,
						'username'    => '',
						'ip'          => substr( (string) $e['ip'], 0, 45 ),
						'message'     => sprintf( '%s — %s %s', $e['label'], $e['method'], $e['uri'] ),
						'context'     => wp_json_encode( $e ),
					),
					array( '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
				);
			}
			fclose( $fh ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			$done[ $name ] = $offset;
		}
		krsort( $stats );
		update_option( self::STATS, array_slice( $stats, 0, 30, true ), false );
		update_option( self::IMPORTED, $done, false );
	}

	/** Add an exception so a rule no longer fires on a path (and optionally one parameter). */
	public static function add_exception( $rule, $path, $param = '' ) {
		$rule = preg_replace( '/[^a-z0-9_*]/', '', strtolower( (string) $rule ) );
		$path = '/' . ltrim( (string) wp_parse_url( (string) $path, PHP_URL_PATH ), '/' );
		if ( '' === $rule ) {
			return;
		}
		$list   = (array) NFP_LG_Settings::get( 'waf_exceptions' );
		$list[] = array(
			'rule'  => $rule,
			'path'  => $path,
			'param' => substr( (string) $param, 0, 100 ),
		);
		$list = array_values( array_unique( $list, SORT_REGULAR ) );
		NFP_LG_Settings::update( array( 'waf_exceptions' => $list ) );
		/* translators: 1: rule, 2: path */
		NFP_LG_Logger::log( 'waf_exception', sprintf( __( 'Firewall exception added: rule %1$s on %2$s', 'nfp-login-guard' ), $rule, $path ), NFP_LG_Logger::WARNING );
	}
}
