<?php
/**
 * Firewall bootstrap, loaded by the auto_prepend_file loader in the site root
 * (or by the plugin itself when the loader is not installed).
 */

if ( defined( 'NFP_LG_WAF_LOADED' ) ) {
	return;
}
define( 'NFP_LG_WAF_LOADED', defined( 'NFP_LG_WAF_AS_PLUGIN' ) ? 'plugin' : 'prepend' );

if ( ! defined( 'NFP_LG_WAF_DATA' ) || ! is_file( NFP_LG_WAF_DATA . 'config.php' ) ) {
	return;
}

require_once __DIR__ . '/engine.php';

$nfp_lg_waf_cfg = include NFP_LG_WAF_DATA . 'config.php';
if ( is_array( $nfp_lg_waf_cfg ) ) {
	try {
		( new NFP_LG_WAF( $nfp_lg_waf_cfg, NFP_LG_WAF_DATA ) )->run();
	} catch ( Throwable $e ) {
		// Never take the site down because of the firewall.
		error_log( 'NFP Login Guard firewall: ' . $e->getMessage() );
	}
}
unset( $nfp_lg_waf_cfg );
