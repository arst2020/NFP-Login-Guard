<?php
/**
 * Security event log stored in its own table.
 */

defined( 'ABSPATH' ) || exit;

class NFP_LG_Logger {

	const INFO     = 'info';
	const WARNING  = 'warning';
	const CRITICAL = 'critical';

	public static function table() {
		global $wpdb;
		return $wpdb->prefix . 'nfp_lg_log';
	}

	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$table   = self::table();
		$sql     = "CREATE TABLE {$table} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			created_gmt datetime NOT NULL,
			event varchar(40) NOT NULL,
			severity varchar(10) NOT NULL DEFAULT 'info',
			user_id bigint(20) unsigned NOT NULL DEFAULT 0,
			username varchar(60) NOT NULL DEFAULT '',
			ip varchar(45) NOT NULL DEFAULT '',
			message text NOT NULL,
			context longtext NULL,
			PRIMARY KEY  (id),
			KEY event (event),
			KEY created_gmt (created_gmt),
			KEY ip (ip)
		) {$charset};";
		dbDelta( $sql );
		update_option( 'nfp_lg_db_version', NFP_LG_DB_VERSION, false );
	}

	/**
	 * @param string $event    Machine name, e.g. login_failed.
	 * @param string $message  Human readable text (already translated).
	 * @param string $severity info|warning|critical.
	 * @param array  $context  Extra data stored as JSON.
	 * @param int    $user_id  Related user.
	 * @param string $username Related username.
	 */
	public static function log( $event, $message, $severity = self::INFO, array $context = array(), $user_id = 0, $username = '' ) {
		global $wpdb;

		if ( ! $user_id && ! $username && function_exists( 'wp_get_current_user' ) && did_action( 'set_current_user' ) ) {
			$current = wp_get_current_user();
			if ( $current && $current->exists() ) {
				$user_id  = $current->ID;
				$username = $current->user_login;
			}
		}

		$context['ua'] = NFP_LG_Utils::user_agent();
		if ( isset( $_SERVER['REQUEST_URI'] ) ) {
			$context['uri'] = substr( esc_url_raw( wp_unslash( $_SERVER['REQUEST_URI'] ) ), 0, 255 );
		}

		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			self::table(),
			array(
				'created_gmt' => gmdate( 'Y-m-d H:i:s' ),
				'event'       => substr( $event, 0, 40 ),
				'severity'    => $severity,
				'user_id'     => (int) $user_id,
				'username'    => substr( (string) $username, 0, 60 ),
				'ip'          => NFP_LG_Utils::client_ip(),
				'message'     => $message,
				'context'     => wp_json_encode( $context ),
			),
			array( '%s', '%s', '%s', '%d', '%s', '%s', '%s', '%s' )
		);
	}

	/**
	 * @return array{rows: array, total: int}
	 */
	public static function query( array $args = array() ) {
		global $wpdb;
		$args = wp_parse_args(
			$args,
			array(
				'event'    => '',
				'severity' => '',
				'search'   => '',
				'per_page' => 50,
				'page'     => 1,
			)
		);

		$where  = array( '1=1' );
		$params = array();
		if ( $args['event'] ) {
			$where[]  = 'event = %s';
			$params[] = $args['event'];
		}
		if ( $args['severity'] ) {
			$where[]  = 'severity = %s';
			$params[] = $args['severity'];
		}
		if ( $args['search'] ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(message LIKE %s OR username LIKE %s OR ip LIKE %s)';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}
		$table     = self::table();
		$where_sql = implode( ' AND ', $where );
		$limit     = max( 1, (int) $args['per_page'] );
		$offset    = ( max( 1, (int) $args['page'] ) - 1 ) * $limit;

		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}";
		$rows_sql  = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT {$limit} OFFSET {$offset}";
		if ( $params ) {
			$count_sql = $wpdb->prepare( $count_sql, $params ); // phpcs:ignore WordPress.DB.PreparedSQL
			$rows_sql  = $wpdb->prepare( $rows_sql, $params );  // phpcs:ignore WordPress.DB.PreparedSQL
		}

		return array(
			'total' => (int) $wpdb->get_var( $count_sql ), // phpcs:ignore WordPress.DB
			'rows'  => $wpdb->get_results( $rows_sql ),    // phpcs:ignore WordPress.DB
		);
	}

	public static function events() {
		global $wpdb;
		$table = self::table();
		return $wpdb->get_col( "SELECT DISTINCT event FROM {$table} ORDER BY event" ); // phpcs:ignore WordPress.DB
	}

	public static function purge_old() {
		global $wpdb;
		$days = max( 1, (int) NFP_LG_Settings::get( 'log_retention_days' ) );
		$table = self::table();
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_gmt < %s", gmdate( 'Y-m-d H:i:s', time() - $days * DAY_IN_SECONDS ) ) ); // phpcs:ignore WordPress.DB
	}

	public static function clear() {
		global $wpdb;
		$table = self::table();
		$wpdb->query( "TRUNCATE TABLE {$table}" ); // phpcs:ignore WordPress.DB
	}

	/**
	 * Has this user logged in from this IP before (successful logins in the log)?
	 */
	public static function user_known_ip( $user_id, $ip ) {
		global $wpdb;
		$table = self::table();
		return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE event = 'login_success' AND user_id = %d AND ip = %s LIMIT 1", $user_id, $ip ) ); // phpcs:ignore WordPress.DB
	}
}
