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
delete_option( 'nfp_lg_quarantine_dir' );

foreach ( array( 'nfp_lg_settings', 'nfp_lg_db_version', 'nfp_lg_lockouts', 'nfp_lg_alerts', 'nfp_lg_block_stats', 'nfp_lg_file_baseline', 'nfp_lg_file_report', 'nfp_lg_recent_updates', 'nfp_lg_show_slug_notice', 'nfp_lg_ai_results' ) as $opt ) {
	delete_option( $opt );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_nfp\_lg\_%' OR option_name LIKE '\_transient\_timeout\_nfp\_lg\_%'" ); // phpcs:ignore WordPress.DB
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}nfp_lg_log" ); // phpcs:ignore WordPress.DB
delete_metadata( 'user', 0, 'nfp_lg_demoted', '', true );
