<?php
/**
 * File integrity monitor.
 *
 *  1. WordPress core files are compared with the official checksums from api.wordpress.org.
 *  2. Plugins from wordpress.org are compared with their official checksums (downloads.wordpress.org/plugin-checksums).
 *  3. Everything under wp-content (plugins, themes, mu-plugins, wp-content root) is compared with a local baseline.
 *  4. Any PHP / executable file inside uploads is listed: uploads should never contain code.
 *
 * Changes in a plugin/theme that WordPress itself just updated are accepted automatically.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_File_Monitor {

	const BASELINE_OPTION = 'nfp_lg_file_baseline';
	const REPORT_OPTION   = 'nfp_lg_file_report';
	const UPDATES_OPTION  = 'nfp_lg_recent_updates';
	const CRON_HOOK       = 'nfp_lg_file_scan';
	const MAX_FILE_SIZE   = 15728640; // 15 MB.

	public function __construct() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'run_scan' ) );
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrade' ), 10, 2 );
	}

	public static function schedule() {
		wp_clear_scheduled_hook( self::CRON_HOOK );
		if ( NFP_LG_Settings::get( 'files_enabled' ) ) {
			$freq = NFP_LG_Settings::get( 'files_frequency' );
			if ( ! in_array( $freq, array( 'hourly', 'twicedaily', 'daily' ), true ) ) {
				$freq = 'twicedaily';
			}
			wp_schedule_event( time() + 300, $freq, self::CRON_HOOK );
		}
	}

	/* -------------------------------------------------------------------- */

	public function on_upgrade( $upgrader, $extra ) {
		if ( empty( $extra['type'] ) ) {
			return;
		}
		// Nothing was written: e.g. an uploaded zip whose folder already exists (WordPress then asks to replace).
		if ( empty( $extra['bulk'] ) && ( ( isset( $upgrader->skin->result ) && is_wp_error( $upgrader->skin->result ) ) || ( is_object( $upgrader ) && property_exists( $upgrader, 'result' ) && ( ! $upgrader->result || is_wp_error( $upgrader->result ) ) ) ) ) {
			return;
		}
		$dirs = array();
		if ( 'plugin' === $extra['type'] ) {
			$items = ! empty( $extra['plugins'] ) ? (array) $extra['plugins'] : array();
			if ( ! empty( $extra['plugin'] ) ) {
				$items[] = $extra['plugin'];
			}
			if ( empty( $items ) && ! empty( $upgrader->result['destination_name'] ) ) {
				$items[] = $upgrader->result['destination_name'] . '/';
			}
			foreach ( $items as $p ) {
				$p      = rtrim( (string) $p, '/' );
				$dirs[] = self::rel( WP_PLUGIN_DIR ) . '/' . ( false !== strpos( $p, '/' ) ? dirname( $p ) : $p );
			}
		} elseif ( 'theme' === $extra['type'] ) {
			$items = ! empty( $extra['themes'] ) ? (array) $extra['themes'] : array();
			if ( ! empty( $extra['theme'] ) ) {
				$items[] = $extra['theme'];
			}
			if ( empty( $items ) && ! empty( $upgrader->result['destination_name'] ) ) {
				$items[] = $upgrader->result['destination_name'];
			}
			foreach ( $items as $t ) {
				$dirs[] = self::rel( get_theme_root() ) . '/' . $t;
			}
		} elseif ( 'translation' === $extra['type'] ) {
			return;
		}

		$action = isset( $extra['action'] ) ? $extra['action'] : 'update';
		// "Replace current with uploaded" is an install over an existing plugin/theme: really an update.
		if ( 'install' === $action && ! empty( $upgrader->skin->overwrite ) ) {
			$action = 'update';
		}
		NFP_LG_Logger::log(
			'upgrader',
			sprintf(
				/* translators: 1: install|update, 2: type, 3: list */
				__( 'WordPress %1$s of %2$s: %3$s', 'nfp-login-guard' ),
				$action,
				$extra['type'],
				$dirs ? implode( ', ', $dirs ) : '-'
			),
			'install' === $action ? NFP_LG_Logger::WARNING : NFP_LG_Logger::INFO
		);
		if ( 'install' === $action ) {
			$names = array_map( 'basename', $dirs );
			NFP_LG_Notifier::alert(
				'plugin_change',
				/* translators: %s: plugin/theme folder names */
				$names ? sprintf( __( 'New plugin or theme installed: %s', 'nfp-login-guard' ), implode( ', ', $names ) ) : __( 'New plugin or theme installed', 'nfp-login-guard' ),
				/* translators: %s: list of folders */
				sprintf( __( 'Installed: %s', 'nfp-login-guard' ), implode( ', ', $dirs ) )
			);
		}

		$recent = get_option( self::UPDATES_OPTION, array() );
		$recent = is_array( $recent ) ? $recent : array();
		foreach ( $dirs as $d ) {
			$recent[ $d ] = time();
		}
		update_option( self::UPDATES_OPTION, $recent, false );
	}

	/* -------------------------------------------------------------------- */

	public static function rel( $abs ) {
		$abs  = wp_normalize_path( $abs );
		$root = wp_normalize_path( ABSPATH );
		// Paths outside the WordPress root stay absolute.
		return 0 === strpos( $abs, $root ) ? ltrim( substr( $abs, strlen( $root ) ), '/' ) : $abs;
	}

	private static function excludes() {
		$out = array();
		foreach ( preg_split( '/[\r\n]+/', (string) NFP_LG_Settings::get( 'files_exclude' ) ) as $line ) {
			$line = trim( str_replace( '\\', '/', $line ), " /\t" );
			if ( '' !== $line ) {
				$out[] = $line;
			}
		}
		return $out;
	}

	private static function excluded( $rel, array $excludes ) {
		foreach ( $excludes as $ex ) {
			if ( $rel === $ex || 0 === strpos( $rel, $ex . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/** Relative path of this plugin's own folder, with a trailing slash. */
	public static function own_dir() {
		return self::rel( NFP_LG_DIR );
	}

	/** md5 list shipped with this release (checksums.json), or null. */
	public static function own_manifest() {
		static $m = false;
		if ( false === $m ) {
			$m    = null;
			$file = NFP_LG_DIR . 'checksums.json';
			if ( is_readable( $file ) ) {
				$data = json_decode( (string) file_get_contents( $file ), true ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				if ( is_array( $data ) && ! empty( $data['files'] ) && ( $data['version'] ?? '' ) === NFP_LG_VERSION ) {
					$m = $data['files'];
				}
			}
		}
		return $m;
	}

	/** Minimum AI confidence for the "trust all AI-clean files" button. */
	const AI_TRUST_MIN = 0.95;

	/**
	 * Mark one file as trusted: its current content becomes part of the baseline.
	 */
	public static function trust_file( $rel ) {
		return self::trust_files( array( $rel ) );
	}

	/**
	 * Mark files as trusted in one baseline write.
	 *
	 * @param string[] $rels  Relative paths.
	 * @param bool     $by_ai Whether the user accepted the AI verdict (logged as such).
	 * @return int|WP_Error Number of files trusted.
	 */
	public static function trust_files( array $rels, $by_ai = false ) {
		$b = get_option( self::BASELINE_OPTION );
		if ( ! is_array( $b ) || ! isset( $b['files'] ) ) {
			return new WP_Error( 'nfp_lg_trust', __( 'No baseline yet. Run a scan first.', 'nfp-login-guard' ) );
		}
		$done = array();
		foreach ( $rels as $rel ) {
			$rel = ltrim( wp_normalize_path( (string) $rel ), '/' );
			if ( '' === $rel ) {
				continue;
			}
			$abs = NFP_LG_Utils::abs_path( $rel );
			if ( $abs && is_file( $abs ) ) {
				$b['files'][ $rel ] = (string) md5_file( $abs );
			} else {
				unset( $b['files'][ $rel ] );
			}
			$done[] = $rel;
		}
		if ( ! $done ) {
			return 0;
		}
		update_option( self::BASELINE_OPTION, $b, false );
		$r = get_option( self::REPORT_OPTION, array() );
		if ( is_array( $r ) && isset( $r['changes'] ) ) {
			foreach ( array( 'added', 'modified', 'deleted' ) as $t ) {
				$r['changes'][ $t ] = array_values( array_diff( (array) ( $r['changes'][ $t ] ?? array() ), $done ) );
			}
			update_option( self::REPORT_OPTION, $r, false );
		}
		foreach ( $done as $rel ) {
			NFP_LG_Logger::log(
				'file_trusted',
				$by_ai
					/* translators: %s: file */
					? sprintf( __( 'File marked as trusted on the AI\'s recommendation: %s', 'nfp-login-guard' ), $rel )
					/* translators: %s: file */
					: sprintf( __( 'File marked as trusted: %s', 'nfp-login-guard' ), $rel ),
				NFP_LG_Logger::INFO
			);
		}
		return count( $done );
	}

	/**
	 * Files the AI judged clean with high confidence and nothing else flags.
	 * Only plain "new/changed since baseline" files qualify: never uploads code,
	 * unknown core files, signature or pattern hits. The verdict is keyed by the
	 * file's current md5, so a file edited after the analysis does not qualify.
	 */
	public static function ai_trust_candidates( array $report ) {
		$heur = (array) ( $report['heuristics'] ?? array() );
		$sigs = (array) ( $report['signatures'] ?? array() );
		$out  = array();
		foreach ( self::suspect_files( $report ) as $rel => $reason ) {
			if ( ! in_array( $reason, array( 'added', 'modified' ), true ) || isset( $sigs[ $rel ] ) || ! empty( $heur[ $rel ] ) ) {
				continue;
			}
			$abs = NFP_LG_Utils::abs_path( $rel );
			if ( ! $abs || NFP_LG_Utils::is_protected_file( $abs ) ) {
				continue;
			}
			$ai = NFP_LG_AI::result_for( $rel );
			if ( $ai && 'clean' === $ai['verdict'] && (float) $ai['confidence'] >= self::AI_TRUST_MIN ) {
				$out[] = $rel;
			}
		}
		return $out;
	}

	/** PHP error logs written by the host; never code, only noise. */
	public static function ignored_name( $name ) {
		return in_array( strtolower( $name ), array( 'error_log', 'php_errorlog', 'php_error.log', '.ds_store', 'thumbs.db' ), true );
	}

	/**
	 * Files in the site root that are known and harmless, checked by content, not just name.
	 */
	public static function known_root_file( $path ) {
		$name = basename( $path );
		if ( 'wp-config.php' === $name ) {
			return true;
		}
		if ( NFP_LG_Firewall::LOADER === $name && is_file( $path ) && filesize( $path ) < 2048 ) {
			$code = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			return false !== strpos( $code, 'NFP Login Guard firewall loader' )
				&& ! preg_match( '/\b(eval|assert|base64_decode|gzinflate|str_rot13|system|exec|shell_exec|passthru|curl_|file_get_contents|fopen)\b|\$_(GET|POST|REQUEST|COOKIE|SERVER)/i', $code );
		}
		if ( 'wordfence-waf.php' === $name && is_file( $path ) && filesize( $path ) < 1024 ) {
			$code = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			return false !== strpos( $code, "wp-content/plugins/wordfence/waf/bootstrap.php" )
				&& ! preg_match( '/\b(eval|assert|base64_decode|gzinflate|str_rot13|system|exec|shell_exec|passthru|curl_|file_get_contents|fopen)\b|\$_(GET|POST|REQUEST|COOKIE|SERVER)/i', $code );
		}
		return false;
	}

	/**
	 * md5 of every file under $dir (relative path => md5).
	 */
	private static function hash_tree( $dir, array $excludes, array &$out ) {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveCallbackFilterIterator(
					new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
					function ( $file ) use ( $excludes ) {
						if ( $file->isLink() || ( $file->isFile() && self::ignored_name( $file->getFilename() ) ) ) {
							return false;
						}
						return ! self::excluded( self::rel( $file->getPathname() ), $excludes );
					}
				),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $it as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}
				$rel = self::rel( $file->getPathname() );
				$out[ $rel ] = $file->getSize() > self::MAX_FILE_SIZE ? 'size:' . $file->getSize() . ':' . $file->getMTime() : (string) md5_file( $file->getPathname() );
			}
		} catch ( Exception $e ) {
			NFP_LG_Logger::log( 'file_scan_error', $e->getMessage(), NFP_LG_Logger::WARNING );
		}
	}

	/** Current state of wp-content code areas. */
	private static function snapshot() {
		$excludes = self::excludes();
		$uploads  = wp_upload_dir( null, false );
		$excludes[] = self::rel( $uploads['basedir'] ); // Uploads are handled separately.
		$excludes[] = self::rel( WP_CONTENT_DIR . '/languages' );
		$excludes[] = self::rel( WP_CONTENT_DIR . '/upgrade' );

		$files = array();
		self::hash_tree( WP_PLUGIN_DIR, $excludes, $files );
		if ( defined( 'WPMU_PLUGIN_DIR' ) ) {
			self::hash_tree( WPMU_PLUGIN_DIR, $excludes, $files );
		}
		self::hash_tree( get_theme_root(), $excludes, $files );
		// Loose files in wp-content root (object-cache.php, advanced-cache.php, db.php ...).
		foreach ( (array) glob( trailingslashit( WP_CONTENT_DIR ) . '*', GLOB_NOSORT ) as $f ) {
			if ( is_file( $f ) && ! is_link( $f ) && ! self::ignored_name( basename( $f ) ) ) {
				$files[ self::rel( $f ) ] = (string) md5_file( $f );
			}
		}
		ksort( $files );
		return $files;
	}

	public static function build_baseline() {
		update_option(
			self::BASELINE_OPTION,
			array(
				'time'  => time(),
				'files' => self::snapshot(),
			),
			false
		);
		update_option( self::UPDATES_OPTION, array(), false );
	}

	/* -------------------------------------------------------------------- */

	/** Compare core files with api.wordpress.org checksums. */
	private static function check_core() {
		global $wp_version, $wp_local_package;
		require_once ABSPATH . 'wp-admin/includes/update.php';

		$result = array(
			'checked'  => false,
			'modified' => array(),
			'missing'  => array(),
			'unknown'  => array(),
		);
		$locale    = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums = get_core_checksums( $wp_version, $locale );
		if ( ! $checksums && 'en_US' !== $locale ) {
			$checksums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $checksums ) ) {
			return $result;
		}
		$result['checked'] = true;

		$optional = array( 'wp-config-sample.php', 'readme.html', 'license.txt', 'wp-content/plugins/hello.php', 'wp-content/plugins/akismet/' );
		foreach ( $checksums as $file => $md5 ) {
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue; // Themes/plugins bundled with core may be removed or updated.
			}
			$path = ABSPATH . $file;
			if ( ! file_exists( $path ) ) {
				if ( ! in_array( $file, $optional, true ) ) {
					$result['missing'][] = $file;
				}
				continue;
			}
			if ( md5_file( $path ) !== $md5 ) {
				$result['modified'][] = $file;
			}
		}

		// Files in wp-admin / wp-includes that core does not ship.
		$found = array();
		self::hash_tree( ABSPATH . 'wp-admin', array(), $found );
		self::hash_tree( ABSPATH . WPINC, array(), $found );
		foreach ( array_keys( $found ) as $rel ) {
			if ( ! isset( $checksums[ $rel ] ) ) {
				$result['unknown'][] = $rel;
			}
		}
		// Unexpected PHP files in the site root.
		foreach ( (array) glob( ABSPATH . '*.php', GLOB_NOSORT ) as $f ) {
			$rel = self::rel( $f );
			if ( ! isset( $checksums[ $rel ] ) && ! self::known_root_file( $f ) ) {
				$result['unknown'][] = $rel;
			}
		}
		return $result;
	}

	/** Compare wordpress.org plugins with their official checksums. */
	private static function check_plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$out = array();
		foreach ( get_plugins() as $file => $data ) {
			if ( false === strpos( $file, '/' ) || empty( $data['Version'] ) ) {
				continue;
			}
			$slug = dirname( $file );
			$sums = self::plugin_checksums( $slug, $data['Version'] );
			if ( null === $sums ) {
				$out[ $slug ] = array( 'status' => 'unverifiable' );
				continue;
			}
			$modified = array();
			$extra    = array();
			$base     = trailingslashit( WP_PLUGIN_DIR ) . $slug . '/';
			foreach ( $sums as $rel => $info ) {
				$path = $base . $rel;
				if ( ! file_exists( $path ) ) {
					continue;
				}
				$expected = isset( $info['md5'] ) ? (array) $info['md5'] : array();
				if ( $expected && ! in_array( md5_file( $path ), $expected, true ) ) {
					$modified[] = $rel;
				}
			}
			$local = array();
			self::hash_tree( $base, array(), $local );
			$prefix = self::rel( $base );
			foreach ( array_keys( $local ) as $rel ) {
				$short = substr( $rel, strlen( $prefix ) );
				if ( ! isset( $sums[ $short ] ) && preg_match( '/\.(php\d?|phtml|phar|pht|inc)$/i', $short ) ) {
					$extra[] = $short;
				}
			}
			$out[ $slug ] = array(
				'status'   => ( $modified || $extra ) ? 'modified' : 'ok',
				'version'  => $data['Version'],
				'modified' => $modified,
				'extra'    => $extra,
			);
		}
		return $out;
	}

	/**
	 * @return array|null file => array(md5, sha256), or null when not on wordpress.org.
	 */
	private static function plugin_checksums( $slug, $version ) {
		$key    = 'nfp_lg_pcs_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return 'none' === $cached ? null : $cached;
		}
		$res = wp_remote_get( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json', array( 'timeout' => 15 ) );
		if ( is_wp_error( $res ) ) {
			return null; // Network problem; try again next scan.
		}
		$body = json_decode( wp_remote_retrieve_body( $res ), true );
		if ( 200 !== wp_remote_retrieve_response_code( $res ) || empty( $body['files'] ) ) {
			set_transient( $key, 'none', WEEK_IN_SECONDS );
			return null;
		}
		set_transient( $key, $body['files'], WEEK_IN_SECONDS );
		return $body['files'];
	}

	/** Empty "Silence is golden" index.php files that many plugins drop into uploads. */
	private static function is_silence_file( $path ) {
		if ( ! is_file( $path ) ) {
			return false;
		}
		// An empty file can do nothing, whatever its name.
		if ( 0 === filesize( $path ) ) {
			return true;
		}
		if ( filesize( $path ) < 256 ) {
			$bare = preg_replace( array( '#/\*.*?\*/#s', '#(//|\#)[^\n]*#', '#<\?(php)?|\?>#i', '#\s+#' ), '', (string) file_get_contents( $path ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( '' === $bare ) {
				return true;
			}
		}
		if ( 'index.php' !== basename( $path ) || filesize( $path ) > 120 ) {
			return false;
		}
		$code = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		return (bool) preg_match( '#^\s*<\?php\s*(//[^\n]*|/\*.*?\*/|\#[^\n]*)?\s*(\?>)?\s*$#s', $code );
	}

	/** Executable files inside uploads. */
	private static function uploads_code() {
		$uploads = wp_upload_dir( null, false );
		$files   = array();
		self::hash_tree( $uploads['basedir'], self::excludes(), $files );
		$out = array();
		foreach ( $files as $rel => $md5 ) {
			if ( preg_match( '/\.(php\d?|phtml|phar|pht|phps|cgi|pl|py|sh|asp|aspx|jsp)$/i', $rel ) || preg_match( '/\.php\./i', basename( $rel ) ) ) {
				if ( self::is_silence_file( 0 === strpos( $rel, '/' ) ? $rel : ABSPATH . $rel ) ) {
					continue;
				}
				$out[ $rel ] = $md5;
			}
		}
		return $out;
	}

	/* -------------------------------------------------------------------- */

	/**
	 * Full scan. Saves a report and raises an alert when something new turns up.
	 */
	public static function run_scan() {
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		$started = microtime( true );

		$baseline = get_option( self::BASELINE_OPTION );
		if ( ! is_array( $baseline ) || empty( $baseline['files'] ) ) {
			self::build_baseline();
			$baseline = get_option( self::BASELINE_OPTION );
		}

		$current  = self::snapshot();
		$old      = $baseline['files'];
		// Baselines made by 1.0.0 still list host error logs; drop them so they do not show as deleted.
		foreach ( array_keys( $old ) as $rel ) {
			if ( self::ignored_name( basename( $rel ) ) ) {
				unset( $old[ $rel ] );
			}
		}
		$recent   = get_option( self::UPDATES_OPTION, array() );
		$recent   = is_array( $recent ) ? $recent : array();

		$changes  = array(
			'added'    => array(),
			'modified' => array(),
			'deleted'  => array(),
		);
		$accepted = 0;
		$in_recent_update = function ( $rel ) use ( $recent ) {
			foreach ( array_keys( $recent ) as $dir ) {
				$dir = rtrim( $dir, '/' );
				if ( $rel === $dir || 0 === strpos( $rel, $dir . '/' ) ) {
					return true;
				}
			}
			return false;
		};

		$own      = self::own_dir();
		$manifest = self::own_manifest();
		$own_bad  = array();
		foreach ( $current as $rel => $md5 ) {
			// This plugin's files are checked against the list shipped with the release, not the baseline.
			if ( null !== $manifest && 0 === strpos( $rel, $own ) ) {
				$key = substr( $rel, strlen( $own ) );
				if ( ( $manifest[ $key ] ?? '' ) === $md5 ) {
					if ( ( $old[ $rel ] ?? '' ) !== $md5 ) {
						$old[ $rel ] = $md5;
						$accepted++;
					}
				} elseif ( ! in_array( $key, array( 'checksums.json' ), true ) ) {
					$own_bad[] = $rel;
				}
				continue;
			}
			// An empty file cannot run anything.
			if ( 'd41d8cd98f00b204e9800998ecf8427e' === $md5 ) {
				if ( ( $old[ $rel ] ?? '' ) !== $md5 ) {
					$old[ $rel ] = $md5;
					$accepted++;
				}
				continue;
			}
			if ( ! isset( $old[ $rel ] ) ) {
				$type = 'added';
			} elseif ( $old[ $rel ] !== $md5 ) {
				$type = 'modified';
			} else {
				continue;
			}
			if ( $in_recent_update( $rel ) ) {
				$old[ $rel ] = $md5;
				$accepted++;
			} else {
				$changes[ $type ][] = $rel;
			}
		}
		foreach ( array_keys( $old ) as $rel ) {
			if ( ! isset( $current[ $rel ] ) ) {
				if ( $in_recent_update( $rel ) || ( null !== $manifest && 0 === strpos( $rel, $own ) ) ) {
					unset( $old[ $rel ] );
					$accepted++;
				} else {
					$changes['deleted'][] = $rel;
				}
			}
		}

		// Fold changes made by WordPress updates into the baseline.
		if ( $accepted ) {
			ksort( $old );
			update_option(
				self::BASELINE_OPTION,
				array(
					'time'  => $baseline['time'],
					'files' => $old,
				),
				false
			);
		}
		update_option( self::UPDATES_OPTION, array(), false );

		$uploads_code = self::uploads_code();

		// Whole plugin/theme folders that are gone: one line per folder instead of thousands.
		$removed_dirs = array();
		$still_deleted = array();
		foreach ( $changes['deleted'] as $rel ) {
			$top = self::top_folder( $rel );
			if ( $top && ! is_dir( ABSPATH . $top ) ) {
				$removed_dirs[ $top ] = isset( $removed_dirs[ $top ] ) ? $removed_dirs[ $top ] + 1 : 1;
			} else {
				$still_deleted[] = $rel;
			}
		}
		$changes['deleted'] = $still_deleted;

		$report = array(
			'time'          => time(),
			'duration'      => round( microtime( true ) - $started, 1 ),
			'baseline_time' => $baseline['time'],
			'files_total'   => count( $current ),
			'changes'       => $changes,
			'own_modified'  => $own_bad,
			'removed_dirs'  => $removed_dirs,
			'accepted'      => $accepted,
			'core'          => self::check_core(),
			'plugins'       => self::check_plugins(),
			'uploads_code'  => array_keys( $uploads_code ),
		);
		$report['deep'] = array();
		if ( NFP_LG_Settings::get( 'files_deep' ) ) {
			$roots = array();
			foreach ( (array) glob( ABSPATH . '*.php', GLOB_NOSORT ) as $f ) {
				$roots[] = self::rel( $f );
			}
			$report['deep'] = NFP_LG_Heuristics::deep_scan( array_merge( array_keys( $current ), $roots, $report['uploads_code'] ) );
		}
		// Known-malware signatures (Linux Malware Detect).
		$sig_files = array();
		foreach ( $current as $rel => $md5 ) {
			if ( 0 !== strpos( $md5, 'size:' ) ) {
				$sig_files[ $rel ] = $md5;
			}
		}
		foreach ( (array) glob( ABSPATH . '*.php', GLOB_NOSORT ) as $f ) {
			$sig_files[ self::rel( $f ) ] = (string) md5_file( $f );
		}
		$sig_files            += $uploads_code;
		$sig                   = NFP_LG_Signatures::scan( $sig_files );
		$report['signatures']  = $sig['matches'];
		$report['sig_pending'] = $sig['pending'];

		$report['heuristics'] = NFP_LG_Heuristics::scan_files( self::suspect_files( $report ) ) + $report['deep'];

		$previous = get_option( self::REPORT_OPTION, array() );
		update_option( self::REPORT_OPTION, $report, false );

		$issues = self::issue_lines( $report );
		$hash   = md5( wp_json_encode( $issues ) );
		$prev_hash = is_array( $previous ) && isset( $previous['issues_hash'] ) ? $previous['issues_hash'] : '';
		$report['issues_hash'] = $hash;
		update_option( self::REPORT_OPTION, $report, false );

		if ( $issues ) {
			$summary = implode( "\n", array_slice( $issues, 0, 60 ) ) . ( count( $issues ) > 60 ? "\n…" : '' );
			NFP_LG_Logger::log(
				'file_changes',
				/* translators: %d: number of findings */
				sprintf( __( 'File scan found %d issue(s).', 'nfp-login-guard' ), count( $issues ) ),
				NFP_LG_Logger::CRITICAL,
				array( 'issues' => array_slice( $issues, 0, 200 ) )
			);
			if ( $hash !== $prev_hash ) {
				NFP_LG_Notifier::alert( 'file_changes', __( 'File changes detected', 'nfp-login-guard' ), $summary );
			}
		} else {
			NFP_LG_Logger::log(
				'file_scan',
				/* translators: 1: number of files, 2: seconds */
				sprintf( __( 'File scan clean: %1$d files checked in %2$s s.', 'nfp-login-guard' ), count( $current ), $report['duration'] ),
				NFP_LG_Logger::INFO
			);
		}
		return $report;
	}

	/** wp-content/plugins/foo/... => wp-content/plugins/foo (same for themes, mu-plugins). */
	public static function top_folder( $rel ) {
		if ( preg_match( '#^(wp-content/(?:plugins|themes|mu-plugins)/[^/]+)/#', $rel, $m ) ) {
			return $m[1];
		}
		return '';
	}

	/**
	 * Every file the report flags, with the reason (relative path => reason key).
	 * Deleted and missing files are left out: there is nothing to open.
	 */
	public static function suspect_files( array $report ) {
		$out = array();
		foreach ( (array) ( $report['uploads_code'] ?? array() ) as $f ) {
			$out[ $f ] = 'uploads_code';
		}
		foreach ( (array) ( $report['core']['modified'] ?? array() ) as $f ) {
			$out[ $f ] = 'core_modified';
		}
		foreach ( (array) ( $report['core']['unknown'] ?? array() ) as $f ) {
			$out[ $f ] = 'core_unknown';
		}
		foreach ( (array) ( $report['plugins'] ?? array() ) as $slug => $p ) {
			$base = self::rel( trailingslashit( WP_PLUGIN_DIR ) . $slug ) . '/';
			foreach ( (array) ( $p['modified'] ?? array() ) as $f ) {
				$out[ $base . $f ] = 'plugin_modified';
			}
			foreach ( (array) ( $p['extra'] ?? array() ) as $f ) {
				$out[ $base . $f ] = 'plugin_extra';
			}
		}
		foreach ( array_keys( (array) ( $report['signatures'] ?? array() ) ) as $f ) {
			$out = array( $f => 'signature' ) + $out;
		}
		foreach ( array_keys( (array) ( $report['deep'] ?? array() ) ) as $f ) {
			$out += array( $f => 'pattern' );
		}
		foreach ( (array) ( $report['changes']['added'] ?? array() ) as $f ) {
			$out += array( $f => 'added' );
		}
		foreach ( (array) ( $report['changes']['modified'] ?? array() ) as $f ) {
			$out += array( $f => 'modified' );
		}
		foreach ( (array) ( $report['own_modified'] ?? array() ) as $f ) {
			$out += array( $f => 'own_modified' );
		}
		// Files removed or quarantined since the scan are no longer a decision to make.
		foreach ( array_keys( $out ) as $f ) {
			if ( ! NFP_LG_Utils::abs_path( $f ) ) {
				unset( $out[ $f ] );
			}
		}
		return $out;
	}

	/** Flat list of human-readable findings. */
	public static function issue_lines( array $report ) {
		$lines = array();
		foreach ( array( 'added', 'modified', 'deleted' ) as $t ) {
			foreach ( (array) ( $report['changes'][ $t ] ?? array() ) as $f ) {
				$lines[] = strtoupper( $t ) . ': ' . $f;
			}
		}
		foreach ( array( 'modified', 'missing', 'unknown' ) as $t ) {
			foreach ( (array) ( $report['core'][ $t ] ?? array() ) as $f ) {
				$lines[] = 'CORE ' . strtoupper( $t ) . ': ' . $f;
			}
		}
		foreach ( (array) ( $report['plugins'] ?? array() ) as $slug => $p ) {
			foreach ( (array) ( $p['modified'] ?? array() ) as $f ) {
				$lines[] = 'PLUGIN MODIFIED: ' . $slug . '/' . $f;
			}
			foreach ( (array) ( $p['extra'] ?? array() ) as $f ) {
				$lines[] = 'PLUGIN EXTRA FILE: ' . $slug . '/' . $f;
			}
		}
		foreach ( (array) ( $report['removed_dirs'] ?? array() ) as $dir => $n ) {
			$lines[] = 'FOLDER REMOVED: ' . $dir . ' (' . (int) $n . ' files)';
		}
		foreach ( (array) ( $report['uploads_code'] ?? array() ) as $f ) {
			$lines[] = 'CODE IN UPLOADS: ' . $f;
		}
		foreach ( (array) ( $report['signatures'] ?? array() ) as $f => $names ) {
			$lines[] = 'KNOWN MALWARE (' . implode( ', ', (array) $names ) . '): ' . $f;
		}
		foreach ( (array) ( $report['heuristics'] ?? array() ) as $f => $rules ) {
			if ( $rules ) {
				$lines[] = 'MALWARE PATTERN (' . implode( ', ', $rules ) . '): ' . $f;
			}
		}
		return $lines;
	}

	public static function report() {
		$r = get_option( self::REPORT_OPTION, array() );
		return is_array( $r ) ? $r : array();
	}

	public static function baseline_info() {
		$b = get_option( self::BASELINE_OPTION );
		return is_array( $b ) ? array( 'time' => $b['time'], 'count' => count( $b['files'] ) ) : null;
	}
}
