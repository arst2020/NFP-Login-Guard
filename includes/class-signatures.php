<?php
/**
 * Malware signatures from Linux Malware Detect (R-fx Networks, GPLv2):
 * MD5 hashes of known malware files and hex patterns (ClamAV syntax) of known shells.
 *
 * The signature pack is downloaded by the site itself from cdn.rfxn.com and checked
 * against its published SHA-256 sidecar, or uploaded by hand when the host blocks
 * outgoing connections. Patterns are compiled to PCRE and grouped so a file is tested
 * with a few dozen regexes instead of thousands.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Signatures {

	const VERSION_URL = 'https://cdn.rfxn.com/downloads/maldet.sigs.ver';
	const PACK_URL    = 'https://cdn.rfxn.com/downloads/maldet-sigpack.tgz';
	const META        = 'nfp_lg_sig_meta';
	const CACHE_FILE  = 'scanned.ser';
	const MAX_BYTES   = 2097152;

	public function __construct() {
		add_action( 'nfp_lg_sig_update', array( __CLASS__, 'cron_update' ) );
		add_action( 'nfp_lg_sig_continue', array( __CLASS__, 'continue_scan' ) );
	}

	public static function dir() {
		$dir = NFP_LG_Firewall::data_dir() . 'sigs/';
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			file_put_contents( $dir . 'index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		return $dir;
	}

	public static function meta() {
		$m = get_option( self::META, array() );
		return is_array( $m ) ? $m : array();
	}

	public static function available() {
		$m = self::meta();
		return ! empty( $m['version'] ) && is_file( self::dir() . 'md5.ser' );
	}

	/* ---------------------------------------------------------------------
	 * Update
	 * ------------------------------------------------------------------- */

	public static function cron_update() {
		if ( NFP_LG_Settings::get( 'sig_auto_update' ) ) {
			$r = self::update();
			if ( is_wp_error( $r ) ) {
				NFP_LG_Logger::log( 'sig_update_error', $r->get_error_message(), NFP_LG_Logger::WARNING );
			}
		}
	}

	/**
	 * @return string|WP_Error 'current', or the new version.
	 */
	public static function update( $force = false ) {
		$res = wp_remote_get( self::VERSION_URL, array( 'timeout' => 20 ) );
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			return new WP_Error( 'nfp_lg_sig', __( 'Could not reach cdn.rfxn.com. If your host blocks outgoing connections, download maldet-sigpack.tgz yourself and upload it here.', 'nfp-login-guard' ) );
		}
		$version = trim( wp_remote_retrieve_body( $res ) );
		if ( ! preg_match( '/^[0-9A-Za-z._-]{4,40}$/', $version ) ) {
			return new WP_Error( 'nfp_lg_sig', __( 'Unexpected answer from the signature server.', 'nfp-login-guard' ) );
		}
		$meta = self::meta();
		if ( ! $force && isset( $meta['version'] ) && $meta['version'] === $version && self::available() ) {
			return 'current';
		}

		require_once ABSPATH . 'wp-admin/includes/file.php';
		$tmp = download_url( self::PACK_URL, 120 );
		if ( is_wp_error( $tmp ) ) {
			return new WP_Error( 'nfp_lg_sig', __( 'Downloading the signature pack failed.', 'nfp-login-guard' ) . ' ' . $tmp->get_error_message() );
		}
		$side = wp_remote_get( self::PACK_URL . '.sha256', array( 'timeout' => 20 ) );
		$want = is_wp_error( $side ) ? '' : strtolower( strtok( trim( wp_remote_retrieve_body( $side ) ), " \t\n" ) );
		if ( ! preg_match( '/^[a-f0-9]{64}$/', (string) $want ) || ! hash_equals( $want, hash_file( 'sha256', $tmp ) ) ) {
			@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return new WP_Error( 'nfp_lg_sig', __( 'The signature pack did not match its published SHA-256 checksum, so it was not used.', 'nfp-login-guard' ) );
		}
		$r = self::import_pack( $tmp, $version, 'cdn.rfxn.com' );
		@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		return is_wp_error( $r ) ? $r : $version;
	}

	/**
	 * Read sigs/md5v2.dat and sigs/hex.dat out of a maldet-sigpack.tgz and compile them.
	 *
	 * @return true|WP_Error
	 */
	public static function import_pack( $file, $version, $source ) {
		if ( ! class_exists( 'PharData' ) ) {
			return new WP_Error( 'nfp_lg_sig', __( 'This server\'s PHP has no Phar extension, so the .tgz pack cannot be opened.', 'nfp-login-guard' ) );
		}
		$tgz = self::dir() . 'incoming-' . wp_generate_password( 8, false ) . '.tgz';
		if ( ! @copy( $file, $tgz ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return new WP_Error( 'nfp_lg_sig', __( 'Could not store the signature pack.', 'nfp-login-guard' ) );
		}
		$files = array();
		try {
			$phar = new PharData( $tgz );
			foreach ( new RecursiveIteratorIterator( $phar ) as $entry ) {
				$name = basename( $entry->getPathname() );
				if ( in_array( $name, array( 'md5v2.dat', 'hex.dat', 'maldet.sigs.ver' ), true ) && $entry->getSize() < 64 * 1048576 ) {
					$files[ $name ] = file_get_contents( $entry->getPathname() ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				}
			}
		} catch ( Exception $e ) {
			@unlink( $tgz ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return new WP_Error( 'nfp_lg_sig', __( 'The file is not a valid signature pack.', 'nfp-login-guard' ) . ' ' . $e->getMessage() );
		}
		unset( $phar );
		@unlink( $tgz ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		foreach ( glob( self::dir() . 'incoming-*' ) as $left ) {
			@unlink( $left ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		if ( empty( $files['md5v2.dat'] ) && empty( $files['hex.dat'] ) ) {
			return new WP_Error( 'nfp_lg_sig', __( 'No md5v2.dat or hex.dat found in the pack.', 'nfp-login-guard' ) );
		}
		if ( ! $version && ! empty( $files['maldet.sigs.ver'] ) ) {
			$version = trim( $files['maldet.sigs.ver'] );
		}
		return self::compile( (string) ( $files['md5v2.dat'] ?? '' ), (string) ( $files['hex.dat'] ?? '' ), $version ? $version : gmdate( 'YmdHis' ), $source );
	}

	/** Compile raw signature text into the files the scanner loads. */
	public static function compile( $md5_text, $hex_text, $version, $source ) {
		// MD5: HASH:SIZE:{MD5}name
		$md5 = array();
		foreach ( preg_split( '/\r?\n/', $md5_text ) as $line ) {
			$p = explode( ':', trim( $line ), 3 );
			if ( 3 === count( $p ) && preg_match( '/^[a-f0-9]{32}$/i', $p[0] ) ) {
				$md5[ strtolower( $p[0] ) ] = preg_replace( '/^\{MD5\}/', '', $p[2] );
			}
		}

		// HEX: PATTERN:{HEX}name
		$literal  = array();
		$wildcard = array();
		$skipped  = 0;
		foreach ( preg_split( '/\r?\n/', $hex_text ) as $line ) {
			$line = trim( $line );
			$pos  = strpos( $line, ':' );
			if ( '' === $line || false === $pos ) {
				continue;
			}
			$pattern = strtolower( substr( $line, 0, $pos ) );
			$name    = preg_replace( '/^\{HEX\}/', '', substr( $line, $pos + 1 ) );
			if ( preg_match( '/^(?:[0-9a-f]{2})+$/', $pattern ) ) {
				if ( strlen( $pattern ) >= 16 ) { // At least 8 bytes, or it matches everything.
					$literal[] = array( $name, hex2bin( $pattern ) );
				} else {
					$skipped++;
				}
				continue;
			}
			$re = self::hex_to_regex( $pattern );
			if ( null === $re ) {
				$skipped++;
				continue;
			}
			$wildcard[] = array( $name, $re, self::longest_run( $pattern ) );
		}

		// Index every signature by a 4-byte "anchor" taken from its longest fixed part.
		// A file is first cut into all its 4-byte pieces (fast, done in C by PHP); only
		// signatures whose anchor occurs in the file are then checked for real.
		$sigs    = array();
		$anchors = array();
		$always  = array();
		foreach ( $literal as $l ) {
			$idx    = count( $sigs );
			$sigs[] = array( $l[0], 'l', $l[1] );
			$anchors[ self::anchor_of( $l[1] ) ][] = $idx;
		}
		foreach ( $wildcard as $w ) {
			list( $name, $re, $run ) = $w;
			if ( false === @preg_match( '~' . $re . '~s', '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				$skipped++;
				continue;
			}
			$idx    = count( $sigs );
			$sigs[] = array( $name, 'r', '~' . $re . '~s' );
			if ( strlen( $run ) >= 4 ) {
				$anchors[ self::anchor_of( $run ) ][] = $idx;
			} else {
				$always[] = $idx;
			}
		}
		$final = array(
			'sigs'    => $sigs,
			'anchors' => $anchors,
			'always'  => $always,
		);

		$dir = self::dir();
		file_put_contents( $dir . 'md5.ser', serialize( $md5 ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.DiscouragedPHPFunctions
		file_put_contents( $dir . 'hex.ser', serialize( $final ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.DiscouragedPHPFunctions
		@unlink( $dir . self::CACHE_FILE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors — new signatures: rescan everything.

		$meta = array(
			'version' => $version,
			'source'  => $source,
			'time'    => time(),
			'md5'     => count( $md5 ),
			'hex'     => count( $sigs ),
			'skipped' => $skipped,
		);
		update_option( self::META, $meta, false );
		NFP_LG_Logger::log(
			'sig_update',
			/* translators: 1: version, 2: md5 count, 3: hex count */
			sprintf( __( 'Malware signatures updated to %1$s: %2$d file hashes, %3$d code patterns.', 'nfp-login-guard' ), $version, $meta['md5'], $meta['hex'] ),
			NFP_LG_Logger::INFO,
			$meta
		);
		return true;
	}

	/** 4 bytes from the middle of a fixed byte run: less common than the very start. */
	private static function anchor_of( $bytes ) {
		$len = strlen( $bytes );
		return substr( $bytes, $len > 8 ? intdiv( $len - 4, 2 ) : 0, 4 );
	}

	/** Longest run of plain bytes in a ClamAV pattern (wildcards and alternatives break a run). */
	private static function longest_run( $p ) {
		$best = '';
		$run  = '';
		$i    = 0;
		$n    = strlen( $p );
		while ( $i < $n ) {
			$c = $p[ $i ];
			$d = $i + 1 < $n ? $p[ $i + 1 ] : '';
			if ( ctype_xdigit( $c ) && '' !== $d && ctype_xdigit( $d ) ) {
				$run .= chr( hexdec( $c . $d ) );
				$i   += 2;
				continue;
			}
			if ( strlen( $run ) > strlen( $best ) ) {
				$best = $run;
			}
			$run = '';
			if ( '(' === $c || '{' === $c || '[' === $c ) {
				$close = strpos( $p, '(' === $c ? ')' : ( '{' === $c ? '}' : ']' ), $i );
				$i     = false === $close ? $n : $close + 1;
			} elseif ( '*' === $c ) {
				$i++;
			} else {
				$i += 2; // ??, ?x or x?
			}
		}
		return strlen( $run ) > strlen( $best ) ? $run : $best;
	}

	private static function bytes_regex( $bytes ) {
		$out = '';
		$len = strlen( $bytes );
		for ( $i = 0; $i < $len; $i++ ) {
			$out .= sprintf( '\x%02x', ord( $bytes[ $i ] ) );
		}
		return $out;
	}

	/**
	 * ClamAV hex pattern => PCRE fragment (no capture groups), or null if unsupported.
	 * Supports: hex bytes, ??, nibble a?/?a, *, {n}, {n-m}, {-m}, {n-}, [n-m], (aa|bb|...).
	 */
	public static function hex_to_regex( $p, $inner = false ) {
		$out = '';
		$i   = 0;
		$n   = strlen( $p );
		$min_literal = 0;
		while ( $i < $n ) {
			$c = $p[ $i ];
			if ( ctype_xdigit( $c ) && $i + 1 < $n && ctype_xdigit( $p[ $i + 1 ] ) ) {
				$out .= '\x' . $c . $p[ $i + 1 ];
				$min_literal++;
				$i += 2;
			} elseif ( '?' === $c && $i + 1 < $n && '?' === $p[ $i + 1 ] ) {
				$out .= '.';
				$i   += 2;
			} elseif ( '?' === $c && $i + 1 < $n && ctype_xdigit( $p[ $i + 1 ] ) ) {
				$lo   = hexdec( $p[ $i + 1 ] );
				$set  = '';
				for ( $h = 0; $h < 16; $h++ ) {
					$set .= sprintf( '\x%02x', $h * 16 + $lo );
				}
				$out .= '[' . $set . ']';
				$i   += 2;
			} elseif ( ctype_xdigit( $c ) && $i + 1 < $n && '?' === $p[ $i + 1 ] ) {
				$hi   = hexdec( $c ) * 16;
				$out .= sprintf( '[\x%02x-\x%02x]', $hi, $hi + 15 );
				$i   += 2;
			} elseif ( '*' === $c ) {
				$out .= '.*?';
				$i++;
			} elseif ( '{' === $c || '[' === $c ) {
				$close = strpos( $p, '{' === $c ? '}' : ']', $i );
				if ( false === $close ) {
					return null;
				}
				$range = substr( $p, $i + 1, $close - $i - 1 );
				if ( preg_match( '/^(\d+)$/', $range, $m ) ) {
					$out .= '.{' . (int) $m[1] . '}';
				} elseif ( preg_match( '/^(\d*)-(\d*)$/', $range, $m ) ) {
					$lo   = '' === $m[1] ? 0 : (int) $m[1];
					$out .= '' === $m[2] ? '.{' . $lo . ',}' : '.{' . $lo . ',' . (int) $m[2] . '}';
				} else {
					return null;
				}
				$i = $close + 1;
			} elseif ( '(' === $c ) {
				$close = strpos( $p, ')', $i );
				if ( false === $close ) {
					return null;
				}
				$alts = array();
				foreach ( explode( '|', substr( $p, $i + 1, $close - $i - 1 ) ) as $alt ) {
					$sub = self::hex_to_regex( $alt, true );
					if ( null === $sub || '' === $alt ) {
						return null;
					}
					$alts[] = $sub;
				}
				$out .= '(?:' . implode( '|', $alts ) . ')';
				$i    = $close + 1;
			} else {
				return null; // !, (B), (L) and other ClamAV extras are not supported.
			}
		}
		if ( $inner ) {
			return '' === $out ? null : $out;
		}
		// Too few fixed bytes would match almost any file.
		return $min_literal >= 6 ? $out : null;
	}

	/* ---------------------------------------------------------------------
	 * Scan
	 * ------------------------------------------------------------------- */

	private static $md5  = null;
	private static $hex  = null;

	private static function load() {
		if ( null === self::$md5 ) {
			$dir       = self::dir();
			$md5       = is_file( $dir . 'md5.ser' ) ? unserialize( (string) file_get_contents( $dir . 'md5.ser' ), array( 'allowed_classes' => false ) ) : array(); // phpcs:ignore
			$hex       = is_file( $dir . 'hex.ser' ) ? unserialize( (string) file_get_contents( $dir . 'hex.ser' ), array( 'allowed_classes' => false ) ) : array(); // phpcs:ignore
			self::$md5 = is_array( $md5 ) ? $md5 : array();
			self::$hex = ( is_array( $hex ) && isset( $hex['sigs'] ) ) ? $hex : array( 'sigs' => array(), 'anchors' => array(), 'always' => array() );
		}
	}

	/** @return string[] signature names matching this content. */
	public static function match_content( $content ) {
		self::load();
		if ( empty( self::$hex['sigs'] ) ) {
			return array();
		}
		$cands = self::$hex['always'];
		$len   = strlen( $content );
		// Work in windows so huge files do not need huge arrays.
		for ( $pos = 0; $pos < $len; $pos += 262144 ) {
			$win   = substr( $content, $pos, 262144 + 3 );
			$grams = array_flip( str_split( $win, 4 ) );
			for ( $o = 1; $o < 4; $o++ ) {
				if ( strlen( $win ) > $o ) {
					$grams += array_flip( str_split( substr( $win, $o ), 4 ) );
				}
			}
			foreach ( array_intersect_key( self::$hex['anchors'], $grams ) as $ids ) {
				foreach ( $ids as $id ) {
					$cands[] = $id;
				}
			}
		}
		$hits = array();
		foreach ( array_unique( $cands ) as $id ) {
			$sig = self::$hex['sigs'][ $id ];
			$ok  = 'l' === $sig[1] ? false !== strpos( $content, $sig[2] ) : (bool) @preg_match( $sig[2], $content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( $ok ) {
				$hits[] = $sig[0];
				if ( count( $hits ) >= 5 ) {
					break;
				}
			}
		}
		return $hits;
	}

	public static function match_md5( $md5 ) {
		self::load();
		return isset( self::$md5[ $md5 ] ) ? self::$md5[ $md5 ] : '';
	}

	private static function read_cache() {
		$f = self::dir() . self::CACHE_FILE;
		$c = is_file( $f ) ? unserialize( (string) file_get_contents( $f ), array( 'allowed_classes' => false ) ) : array(); // phpcs:ignore
		return is_array( $c ) ? $c : array();
	}

	private static function write_cache( array $c ) {
		file_put_contents( self::dir() . self::CACHE_FILE, serialize( $c ), LOCK_EX ); // phpcs:ignore
	}

	/**
	 * Check files against the signatures. Files already checked with the same content and
	 * signature version are skipped, so after the first run only changed files cost time.
	 *
	 * @param array $files   relative path => md5.
	 * @param float $budget  Seconds to spend; the rest is continued by a scheduled event.
	 * @return array{matches: array, pending: int}
	 */
	public static function scan( array $files, $budget = 40.0 ) {
		if ( ! self::available() || ! NFP_LG_Settings::get( 'sig_enabled' ) ) {
			return array( 'matches' => array(), 'pending' => 0 );
		}
		$meta    = self::meta();
		$ver     = $meta['version'];
		$cache   = self::read_cache();
		$start   = microtime( true );
		$pending = 0;
		$fresh   = array();

		foreach ( $files as $rel => $md5 ) {
			if ( isset( $cache[ $rel ] ) && $cache[ $rel ]['m'] === $md5 && $cache[ $rel ]['v'] === $ver ) {
				$fresh[ $rel ] = $cache[ $rel ];
				continue;
			}
			if ( microtime( true ) - $start > $budget ) {
				$pending++;
				continue;
			}
			$hits = array();
			$name = self::match_md5( $md5 );
			if ( $name ) {
				$hits[] = $name;
			}
			$kind = NFP_LG_Heuristics::kind( $rel );
			if ( ! $hits && in_array( $kind, array( 'php', 'js', 'html' ), true ) ) {
				$abs = NFP_LG_Utils::abs_path( $rel );
				if ( $abs && ! NFP_LG_Utils::is_protected_file( $abs ) && filesize( $abs ) <= self::MAX_BYTES ) {
					$hits = self::match_content( (string) file_get_contents( $abs ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				}
			}
			$fresh[ $rel ] = array(
				'm' => $md5,
				'v' => $ver,
				'h' => $hits,
			);
		}
		self::write_cache( $fresh );

		$matches = array();
		foreach ( $fresh as $rel => $row ) {
			if ( ! empty( $row['h'] ) ) {
				$matches[ $rel ] = $row['h'];
			}
		}
		if ( $pending ) {
			wp_clear_scheduled_hook( 'nfp_lg_sig_continue' );
			wp_schedule_single_event( time() + 60, 'nfp_lg_sig_continue' );
		}
		return array(
			'matches' => $matches,
			'pending' => $pending,
		);
	}

	/** A long first scan continues in the background. */
	public static function continue_scan() {
		NFP_LG_File_Monitor::run_scan();
	}
}
