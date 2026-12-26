<?php
/**
 * Quarantine: moves a suspicious file out of reach (renamed, in a locked folder) so it
 * can be restored if it turns out to be harmless. Also restores modified WordPress core
 * files from the official copy, verified against the official checksum.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Quarantine {

	const OPTION     = 'nfp_lg_quarantine';
	const DIR_OPTION = 'nfp_lg_quarantine_dir';

	/** Locked folder inside wp-content with an unguessable name. */
	public static function dir() {
		$name = get_option( self::DIR_OPTION );
		if ( ! $name ) {
			$name = 'nfp-lg-quarantine-' . strtolower( wp_generate_password( 16, false ) );
			update_option( self::DIR_OPTION, $name, false );
		}
		$dir = trailingslashit( WP_CONTENT_DIR ) . $name;
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		// Block web access on Apache, LiteSpeed and IIS; files also have no executable extension.
		$guards = array(
			'.htaccess'  => "Require all denied\nDeny from all\n<IfModule mod_php.c>\nphp_flag engine off\n</IfModule>\n",
			'index.php'  => "<?php\n// Silence is golden.\n",
			'web.config' => '<?xml version="1.0"?><configuration><system.webServer><authorization><deny users="*" /></authorization></system.webServer></configuration>',
		);
		foreach ( $guards as $file => $content ) {
			if ( ! file_exists( $dir . '/' . $file ) ) {
				file_put_contents( $dir . '/' . $file, $content ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
		}
		return $dir;
	}

	public static function items() {
		$items = get_option( self::OPTION, array() );
		return is_array( $items ) ? $items : array();
	}

	private static function save( array $items ) {
		update_option( self::OPTION, $items, false );
	}

	/**
	 * @return true|WP_Error
	 */
	public static function quarantine( $rel, $reason = '' ) {
		$abs = NFP_LG_Utils::abs_path( $rel );
		if ( ! $abs ) {
			return new WP_Error( 'nfp_lg_path', __( 'File not found or outside the WordPress folder.', 'nfp-login-guard' ) );
		}
		if ( NFP_LG_Utils::is_protected_file( $abs ) ) {
			return new WP_Error( 'nfp_lg_protected', __( 'This file is protected and cannot be quarantined.', 'nfp-login-guard' ) );
		}
		if ( 0 === strpos( $abs, wp_normalize_path( self::dir() ) ) ) {
			return new WP_Error( 'nfp_lg_path', __( 'This file is already in quarantine.', 'nfp-login-guard' ) );
		}

		$id     = gmdate( 'Ymd-His' ) . '-' . strtolower( wp_generate_password( 6, false ) );
		$target = self::dir() . '/' . $id . '.quarantined';
		$md5    = md5_file( $abs );
		$size   = filesize( $abs );

		if ( ! @rename( $abs, $target ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( ! @copy( $abs, $target ) || ! @unlink( $abs ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				return new WP_Error( 'nfp_lg_move', __( 'Could not move the file. Check file permissions or remove it over FTP.', 'nfp-login-guard' ) );
			}
		}
		@chmod( $target, 0400 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors

		$rel_clean = NFP_LG_File_Monitor::rel( $abs );
		$items       = self::items();
		$items[ $id ] = array(
			'path'   => $rel_clean,
			'md5'    => $md5,
			'size'   => $size,
			'time'   => time(),
			'reason' => $reason,
			'user'   => get_current_user_id(),
		);
		self::save( $items );

		NFP_LG_Logger::log(
			'quarantine',
			/* translators: %s: file path */
			sprintf( __( 'File quarantined: %s', 'nfp-login-guard' ), $rel_clean ),
			NFP_LG_Logger::WARNING,
			array( 'md5' => $md5, 'reason' => $reason )
		);
		return true;
	}

	/**
	 * @return true|WP_Error
	 */
	public static function restore( $id ) {
		$items = self::items();
		if ( ! isset( $items[ $id ] ) ) {
			return new WP_Error( 'nfp_lg_missing', __( 'Quarantine item not found.', 'nfp-login-guard' ) );
		}
		$item   = $items[ $id ];
		$source = self::dir() . '/' . $id . '.quarantined';
		$dest   = ( 0 === strpos( $item['path'], '/' ) ) ? $item['path'] : ABSPATH . $item['path'];
		if ( file_exists( $dest ) ) {
			return new WP_Error( 'nfp_lg_exists', __( 'A file already exists at the original location.', 'nfp-login-guard' ) );
		}
		if ( ! is_dir( dirname( $dest ) ) ) {
			wp_mkdir_p( dirname( $dest ) );
		}
		@chmod( $source, 0644 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! @rename( $source, $dest ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return new WP_Error( 'nfp_lg_move', __( 'Could not restore the file.', 'nfp-login-guard' ) );
		}
		unset( $items[ $id ] );
		self::save( $items );
		/* translators: %s: file path */
		NFP_LG_Logger::log( 'quarantine_restore', sprintf( __( 'File restored from quarantine: %s', 'nfp-login-guard' ), $item['path'] ), NFP_LG_Logger::WARNING );
		return true;
	}

	public static function delete( $id ) {
		$items = self::items();
		if ( ! isset( $items[ $id ] ) ) {
			return;
		}
		$file = self::dir() . '/' . $id . '.quarantined';
		if ( file_exists( $file ) ) {
			@chmod( $file, 0644 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		/* translators: %s: file path */
		NFP_LG_Logger::log( 'quarantine_delete', sprintf( __( 'Quarantined file deleted permanently: %s', 'nfp-login-guard' ), $items[ $id ]['path'] ), NFP_LG_Logger::WARNING );
		unset( $items[ $id ] );
		self::save( $items );
	}

	/** Raw content of a quarantined file, for viewing. */
	public static function content( $id ) {
		$file = self::dir() . '/' . $id . '.quarantined';
		return is_file( $file ) ? (string) file_get_contents( $file, false, null, 0, 512000 ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions
	}

	/* ---------------------------------------------------------------------
	 * Core files
	 * ------------------------------------------------------------------- */

	/**
	 * Replace a modified core file with the official one from core.svn.wordpress.org.
	 * The download is accepted only if its md5 matches the official checksum.
	 * The current (modified) file is quarantined first.
	 *
	 * @return true|WP_Error
	 */
	public static function restore_core_file( $rel ) {
		global $wp_version;
		require_once ABSPATH . 'wp-admin/includes/update.php';

		$rel = ltrim( str_replace( '\\', '/', (string) $rel ), '/' );
		if ( false !== strpos( $rel, '..' ) || 0 === strpos( $rel, 'wp-content/' ) ) {
			return new WP_Error( 'nfp_lg_path', __( 'Not a WordPress core file.', 'nfp-login-guard' ) );
		}
		$sums = get_core_checksums( $wp_version, 'en_US' );
		if ( ! is_array( $sums ) || empty( $sums[ $rel ] ) ) {
			return new WP_Error( 'nfp_lg_sum', __( 'No official checksum for this file, so it cannot be restored automatically.', 'nfp-login-guard' ) );
		}
		$res = wp_remote_get( 'https://core.svn.wordpress.org/tags/' . rawurlencode( $wp_version ) . '/' . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ), array( 'timeout' => 30 ) );
		if ( is_wp_error( $res ) || 200 !== wp_remote_retrieve_response_code( $res ) ) {
			return new WP_Error( 'nfp_lg_dl', __( 'Could not download the official file.', 'nfp-login-guard' ) );
		}
		$body = wp_remote_retrieve_body( $res );
		if ( md5( $body ) !== $sums[ $rel ] ) {
			return new WP_Error( 'nfp_lg_sum', __( 'The downloaded file does not match the official checksum. Nothing was changed.', 'nfp-login-guard' ) );
		}

		$abs = ABSPATH . $rel;
		if ( file_exists( $abs ) ) {
			$q = self::quarantine( $rel, 'core_restore' );
			if ( is_wp_error( $q ) ) {
				return $q;
			}
		}
		if ( false === file_put_contents( $abs, $body ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
			return new WP_Error( 'nfp_lg_write', __( 'Could not write the file. Check file permissions.', 'nfp-login-guard' ) );
		}
		/* translators: %s: file path */
		NFP_LG_Logger::log( 'core_restored', sprintf( __( 'Core file restored from the official copy: %s', 'nfp-login-guard' ), $rel ), NFP_LG_Logger::WARNING );
		return true;
	}
}
