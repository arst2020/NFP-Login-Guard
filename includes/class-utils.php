<?php
/**
 * Small helpers: client IP, CIDR matching.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Utils {

	/**
	 * Client IP. Only REMOTE_ADDR is trustworthy unless the site really sits
	 * behind a proxy (Cloudflare, nginx), which the admin chooses in the settings.
	 */
	public static function client_ip() {
		$source = NFP_LG_Settings::get( 'ip_source' );
		$allowed_sources = array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' );
		if ( ! in_array( $source, $allowed_sources, true ) ) {
			$source = 'REMOTE_ADDR';
		}

		$ip = '';
		if ( ! empty( $_SERVER[ $source ] ) ) {
			$raw = wp_unslash( $_SERVER[ $source ] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			// X-Forwarded-For: first address is the original client.
			$parts = explode( ',', (string) $raw );
			$ip    = trim( $parts[0] );
		}
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) && ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
			$ip = trim( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		}
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
	}

	/**
	 * Parse a textarea of IPs / CIDR ranges (one per line, # comments allowed).
	 *
	 * @return string[]
	 */
	public static function parse_ip_list( $text ) {
		$out = array();
		foreach ( preg_split( '/[\r\n,]+/', (string) $text ) as $line ) {
			$line = trim( preg_replace( '/#.*$/', '', $line ) );
			if ( '' === $line ) {
				continue;
			}
			if ( self::valid_ip_or_cidr( $line ) ) {
				$out[] = $line;
			}
		}
		return array_values( array_unique( $out ) );
	}

	public static function valid_ip_or_cidr( $entry ) {
		if ( filter_var( $entry, FILTER_VALIDATE_IP ) ) {
			return true;
		}
		if ( strpos( $entry, '/' ) === false ) {
			return false;
		}
		list( $net, $bits ) = explode( '/', $entry, 2 );
		if ( ! filter_var( $net, FILTER_VALIDATE_IP ) || ! ctype_digit( $bits ) ) {
			return false;
		}
		$max = filter_var( $net, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ? 128 : 32;
		return (int) $bits <= $max;
	}

	public static function ip_in_list( $ip, array $list ) {
		foreach ( $list as $entry ) {
			if ( self::ip_matches( $ip, $entry ) ) {
				return true;
			}
		}
		return false;
	}

	public static function ip_matches( $ip, $entry ) {
		if ( strpos( $entry, '/' ) === false ) {
			return inet_pton( $ip ) === @inet_pton( $entry ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		list( $net, $bits ) = explode( '/', $entry, 2 );
		$ip_bin  = @inet_pton( $ip );  // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$net_bin = @inet_pton( $net ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( false === $ip_bin || false === $net_bin || strlen( $ip_bin ) !== strlen( $net_bin ) ) {
			return false;
		}
		$bits  = (int) $bits;
		$bytes = intdiv( $bits, 8 );
		$rest  = $bits % 8;
		if ( substr( $ip_bin, 0, $bytes ) !== substr( $net_bin, 0, $bytes ) ) {
			return false;
		}
		if ( 0 === $rest ) {
			return true;
		}
		$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
		return ( $ip_bin[ $bytes ] & $mask ) === ( $net_bin[ $bytes ] & $mask );
	}

	public static function is_whitelisted( $ip = null ) {
		$ip = $ip ? $ip : self::client_ip();
		return self::ip_in_list( $ip, self::parse_ip_list( NFP_LG_Settings::get( 'ip_whitelist' ) ) );
	}

	/**
	 * Turn a path from a scan report into a real absolute path, but only if it is a
	 * file inside the WordPress folder or wp-content (no ../ tricks, no symlinks out).
	 *
	 * @return string|false
	 */
	public static function abs_path( $rel ) {
		$rel = str_replace( "\0", '', (string) $rel );
		if ( '' === $rel ) {
			return false;
		}
		$candidate = ( 0 === strpos( $rel, '/' ) || preg_match( '#^[A-Za-z]:[\\\\/]#', $rel ) ) ? $rel : ABSPATH . $rel;
		$real      = realpath( $candidate );
		if ( false === $real || ! is_file( $real ) ) {
			return false;
		}
		$real  = wp_normalize_path( $real );
		$roots = array_filter( array( realpath( ABSPATH ), realpath( WP_CONTENT_DIR ) ) );
		foreach ( $roots as $root ) {
			$root = trailingslashit( wp_normalize_path( $root ) );
			if ( 0 === strpos( $real, $root ) ) {
				return $real;
			}
		}
		return false;
	}

	/** Files that must never be shown, sent out or moved by the plugin. */
	public static function is_protected_file( $abs ) {
		$abs = wp_normalize_path( $abs );
		if ( 'wp-config.php' === basename( $abs ) ) {
			return true;
		}
		return 0 === strpos( $abs, wp_normalize_path( NFP_LG_DIR ) );
	}

	public static function user_agent() {
		return isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ), 0, 255 ) : '';
	}
}
