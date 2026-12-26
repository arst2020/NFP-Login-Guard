<?php
/**
 * Removes all plugin data.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

// Quarantined files go too (they are copies of malware or broken files).
$nfp_lg_qdir = get_option( 'nfp_lg_quarantine_dir' );
if ( $nfp_lg_qdir && preg_match( '/^nfp-lg-quarantine-[a-z0-9]+$/', $nfp_lg_qdir ) && is_dir( WP_CONTENT_DIR . '/' . $nfp_lg_qdir ) ) {
	foreach ( (array) glob( WP_CONTENT_DIR . '/' . $nfp_lg_qdir . '/{,.}*', GLOB_BRACE ) as $nfp_lg_f ) {
		if ( is_file( $nfp_lg_f ) ) {
			@chmod( $nfp_lg_f, 0644 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			@unlink( $nfp_lg_f ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
	}
	@rmdir( WP_CONTENT_DIR . '/' . $nfp_lg_qdir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
}
delete_option( 'nfp_lg_quarantine' );

// Firewall lines in .htaccess / .user.ini and the data folder.
if ( is_file( ABSPATH . '.htaccess' ) ) {
	require_once ABSPATH . 'wp-admin/includes/misc.php';
	insert_with_markers( ABSPATH . '.htaccess', 'NFP Login Guard WAF', array() );
}
if ( is_file( ABSPATH . '.user.ini' ) ) {
	$nfp_lg_ini = (string) file_get_contents( ABSPATH . '.user.ini' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	file_put_contents( ABSPATH . '.user.ini', preg_replace( '/\n?; BEGIN NFP Login Guard WAF.*?; END NFP Login Guard WAF\n?/s', "\n", $nfp_lg_ini ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions
}
$nfp_lg_data = WP_CONTENT_DIR . '/nfp-lg-data';
if ( is_dir( $nfp_lg_data ) ) {
	$nfp_lg_it = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $nfp_lg_data, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::CHILD_FIRST );
	foreach ( $nfp_lg_it as $nfp_lg_f ) {
		$nfp_lg_f->isDir() ? @rmdir( $nfp_lg_f->getPathname() ) : @unlink( $nfp_lg_f->getPathname() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}
	@rmdir( $nfp_lg_data ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
}
foreach ( array( 'nfp_lg_sig_meta', 'nfp_lg_waf_import', 'nfp_lg_waf_stats', 'nfp_lg_version' ) as $nfp_lg_o ) {
	delete_option( $nfp_lg_o );
}
// The root loader nfp-lg-waf.php is left in place on purpose: PHP can cache .user.ini for
// a few minutes and would fail if the file were gone. It does nothing without the plugin.
delete_option( 'nfp_lg_quarantine_dir' );

foreach ( array( 'nfp_lg_settings', 'nfp_lg_db_version', 'nfp_lg_lockouts', 'nfp_lg_alerts', 'nfp_lg_block_stats', 'nfp_lg_file_baseline', 'nfp_lg_file_report', 'nfp_lg_recent_updates', 'nfp_lg_show_slug_notice', 'nfp_lg_ai_results' ) as $opt ) {
	delete_option( $opt );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_nfp\_lg\_%' OR option_name LIKE '\_transient\_timeout\_nfp\_lg\_%'" ); // phpcs:ignore WordPress.DB
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}nfp_lg_log" ); // phpcs:ignore WordPress.DB
delete_metadata( 'user', 0, 'nfp_lg_demoted', '', true );
