<?php
/**
 * Fast local check for common webshell / injection patterns.
 * Used as a second opinion next to checksums and AI: a match is a reason to look, not proof.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Heuristics {

	const MAX_BYTES = 3145728; // 3 MB.

	/**
	 * Rule name => array( regex, file kinds it applies to ).
	 * Kinds: php (php/phtml/inc/...), js, html, image, any.
	 */
	public static function rules() {
		return apply_filters(
			'nfp_lg_heuristic_rules',
			array(
				'eval_decode'      => array( '/\b(?:eval|assert)\s*\(\s*@?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode|convert_uudecode)\s*\(/i', array( 'php' ) ),
				'exec_user_input'  => array( '/\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(\s*(?:@?\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|stripslashes\s*\(\s*\$_|base64_decode\s*\(\s*\$_)/i', array( 'php' ) ),
				'call_user_input'  => array( '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(/', array( 'php' ) ),
				'preg_replace_e'   => array( '/preg_replace\s*\(\s*([\'"])(.).{0,200}?\2[imsxuADSUXJ]*e[imsxuADSUXJ]*\1\s*,/s', array( 'php' ) ),
				'create_function'  => array( '/\bcreate_function\s*\(/i', array( 'php' ) ),
				'globals_obfusc'   => array( '/\$GLOBALS\s*\[\s*[\'"][^\'"]{1,40}[\'"]\s*\]\s*\[\s*\d+\s*\]\s*\(/', array( 'php' ) ),
				'chr_chain'        => array( '/(?:chr\s*\(\s*\d+\s*\)\s*\.\s*){10,}/i', array( 'php' ) ),
				'hex_blob'         => array( '/(?:\\\\x[0-9a-f]{2}){40,}/i', array( 'php', 'js' ) ),
				'long_base64'      => array( '/[A-Za-z0-9+\/]{3000,}={0,2}/', array( 'php' ) ),
				'remote_include'   => array( '/\b(?:include|require)(?:_once)?\s*\(?\s*[\'"](?:https?|ftp|php|data):/i', array( 'php' ) ),
				'webshell_name'    => array( '/(?:FilesMan|WSOsetcookie|wso_version|c99shell|r57shell|b374k|IndoXploit|AnonymousFox|Alfa[\s_-]?Shell|ALFA_DATA|Mini\s*Shell|Uname:\s*<|Safe_mode:\s*<)/i', array( 'php' ) ),
				'creates_admin'    => array( '/(?:wp_create_user|wp_insert_user)[\s\S]{0,600}?[\'"]administrator[\'"]/i', array( 'php' ) ),
				'php_in_media'     => array( '/<\?php|<\?=/i', array( 'image' ) ),
				'js_charcode'      => array( '/String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){40,}/i', array( 'js', 'php', 'html' ) ),
				'js_unescape_write'=> array( '/document\.write\s*\(\s*(?:unescape|atob)\s*\(/i', array( 'js', 'php', 'html' ) ),
				'hidden_iframe'    => array( '/<iframe[^>]+(?:width\s*=\s*[\'"]?0|height\s*=\s*[\'"]?0|display\s*:\s*none|visibility\s*:\s*hidden)/i', array( 'php', 'html' ) ),
			)
		);
	}

	public static function kind( $path ) {
		$ext = strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( preg_match( '/^(php\d?|phtml|phar|pht|inc|module)$/', $ext ) || preg_match( '/\.php\./i', basename( $path ) ) ) {
			return 'php';
		}
		if ( in_array( $ext, array( 'js', 'mjs' ), true ) ) {
			return 'js';
		}
		if ( in_array( $ext, array( 'html', 'htm', 'shtml' ), true ) ) {
			return 'html';
		}
		if ( in_array( $ext, array( 'ico', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg' ), true ) ) {
			return 'image';
		}
		return 'other';
	}

	/**
	 * @return string[] Names of matched rules.
	 */
	public static function scan_file( $abs ) {
		if ( ! is_file( $abs ) || ! is_readable( $abs ) || filesize( $abs ) > self::MAX_BYTES ) {
			return array();
		}
		$kind = self::kind( $abs );
		if ( 'other' === $kind ) {
			// Unknown extension but PHP inside is itself suspicious (e.g. code hidden in .txt or .log and included).
			$head = (string) file_get_contents( $abs, false, null, 0, 4096 ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( preg_match( '/<\?php/i', $head ) ) {
				$kind = 'php';
			} else {
				return array();
			}
		}
		$code = (string) file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$hits = array();
		foreach ( self::rules() as $name => $rule ) {
			if ( in_array( $kind, $rule[1], true ) && @preg_match( $rule[0], $code ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				$hits[] = $name;
			}
		}
		return $hits;
	}

	/**
	 * @param array $files relative path => reason.
	 * @return array relative path => matched rule names (only files with matches).
	 */
	public static function scan_files( array $files ) {
		$out = array();
		foreach ( array_keys( $files ) as $rel ) {
			$abs  = NFP_LG_Utils::abs_path( $rel );
			$hits = ( $abs && ! NFP_LG_Utils::is_protected_file( $abs ) ) ? self::scan_file( $abs ) : array();
			if ( $hits ) {
				$out[ $rel ] = $hits;
			}
		}
		return $out;
	}

	/** Rules that are rarely seen in legitimate code. */
	public static function strong_rules() {
		return array( 'eval_decode', 'exec_user_input', 'call_user_input', 'globals_obfusc', 'remote_include', 'webshell_name', 'php_in_media' );
	}

	/** Good enough to report on its own in a full-site scan: one strong rule or two weak ones. */
	public static function is_alarming( array $hits ) {
		return (bool) array_intersect( $hits, self::strong_rules() ) || count( $hits ) >= 2;
	}

	/**
	 * Pattern-scan every PHP file (and media file) in the given list, including files that
	 * are already in the trusted baseline: a baseline made after a hack can contain backdoors.
	 *
	 * @param string[] $rels Relative paths.
	 * @return array relative path => rules (alarming files only).
	 */
	public static function deep_scan( array $rels ) {
		$out = array();
		foreach ( $rels as $rel ) {
			$kind = self::kind( $rel );
			if ( ! in_array( $kind, array( 'php', 'image' ), true ) ) {
				continue;
			}
			$abs = NFP_LG_Utils::abs_path( $rel );
			if ( ! $abs || NFP_LG_Utils::is_protected_file( $abs ) ) {
				continue;
			}
			$hits = self::scan_file( $abs );
			if ( $hits && self::is_alarming( $hits ) ) {
				$out[ $rel ] = $hits;
			}
		}
		return $out;
	}

	/** 1-based line numbers that match any rule, for highlighting in the viewer. */
	public static function matching_lines( $code, $kind ) {
		$lines = array();
		foreach ( self::rules() as $rule ) {
			if ( ! in_array( $kind, $rule[1], true ) ) {
				continue;
			}
			if ( @preg_match_all( $rule[0], $code, $m, PREG_OFFSET_CAPTURE ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				foreach ( $m[0] as $hit ) {
					$lines[ substr_count( $code, "\n", 0, $hit[1] ) + 1 ] = true;
				}
			}
		}
		return $lines;
	}
}
