<?php
/**
 * Removes all plugin data.
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

foreach ( array( 'nfp_lg_settings', 'nfp_lg_db_version', 'nfp_lg_lockouts', 'nfp_lg_alerts', 'nfp_lg_block_stats', 'nfp_lg_file_baseline', 'nfp_lg_file_report', 'nfp_lg_recent_updates', 'nfp_lg_show_slug_notice' ) as $opt ) {
	delete_option( $opt );
}
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_nfp\_lg\_%' OR option_name LIKE '\_transient\_timeout\_nfp\_lg\_%'" ); // phpcs:ignore WordPress.DB
$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}nfp_lg_log" ); // phpcs:ignore WordPress.DB
delete_metadata( 'user', 0, 'nfp_lg_demoted', '', true );
