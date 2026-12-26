<?php
/**
 * NFP Login Guard firewall engine.
 *
 * Runs before WordPress (via auto_prepend_file) or, as a fallback, when the plugin loads.
 * Uses no WordPress functions: config, counters, blocks and the block log live in plain
 * files inside the protected data folder (wp-content/nfp-lg-data/waf/).
 */

if ( ! defined( 'NFP_LG_WAF_ENGINE' ) ) :
	define( 'NFP_LG_WAF_ENGINE', '2.0.0' );

	class NFP_LG_WAF {

		/** @var array */
		private $cfg;

		/** @var string */
		private $dir;

		/** @var string */
		private $ip = '0.0.0.0';

		/** @var string Bypass level from the signed cookie: '', 'xss' or 'full'. */
		private $bypass = '';

		public function __construct( array $cfg, $data_dir ) {
			$this->cfg = $cfg + self::defaults();
			$this->dir = rtrim( $data_dir, '/\\' ) . '/';
		}

		public static function defaults() {
			return array(
				'mode'           => 'off', // off | learning | protect.
				'groups'         => array( 'sqli', 'xss', 'lfi', 'rce', 'upload', 'paths', 'bots' ),
				'block_generic_clients' => 0,
				'rate_limit'     => 240,  // Requests per minute per IP, 0 = off.
				'rate_block_min' => 10,
				'autoblock_hits' => 5,    // Rule hits in 10 minutes before the IP is blocked.
				'autoblock_min'  => 60,
				'ip_whitelist'   => array(),
				'ip_blacklist'   => array(),
				'countries'      => array(), // ISO codes blocked via the CF-IPCountry header.
				'ip_source'      => 'REMOTE_ADDR',
				'secret'         => '',
				'exceptions'     => array(), // Each: array( rule, path ).
				'uploads_path'   => '',
			);
		}

		/* -----------------------------------------------------------------
		 * Rules
		 * --------------------------------------------------------------- */

		/**
		 * id => array( group, targets, regex, label ).
		 * Targets: q (query), p (post), c (cookies), u (URI path), a (user agent), j (raw JSON body).
		 * Values are decoded and lower-cased before matching.
		 */
		public static function rules() {
			return array(
				'sqli_union'      => array( 'sqli', 'qpcj', '/\bunion(?:\s|\/\*.*?\*\/|\+|\()+(?:all(?:\s|\/\*.*?\*\/|\+)+|distinct(?:\s|\+)+)?select\b/s', 'SQL injection: UNION SELECT' ),
				'sqli_tautology'  => array( 'sqli', 'qpcj', '/[\'"`)]\s*(?:or|and|xor|\|\||&&)\s*[\'"`(]?\s*(\d+|[\'"]\w*[\'"])\s*[\'"`)]?\s*(?:=|<>|!=|like|>|<)\s*[\'"`(]?\s*\1\b/', 'SQL injection: always-true condition' ),
				'sqli_functions'  => array( 'sqli', 'qpcj', '/\b(?:(?:sleep|benchmark|pg_sleep)\s*\(\s*\d|waitfor\s+delay\s+\'|extractvalue\s*\(|updatexml\s*\(|load_file\s*\(|into\s+(?:out|dump)file\b|information_schema\.|@@version\b|group_concat\s*\(\s*(?:table_name|column_name|user_login|user_pass))/', 'SQL injection: database function' ),
				'sqli_stacked'    => array( 'sqli', 'qc',   '/[\'"`]\s*;\s*(?:drop|delete|insert|update|alter|create|truncate|exec)\s+/', 'SQL injection: stacked query' ),
				'xss_script'      => array( 'xss',  'qpcj', '/<\s*\/?\s*script\b/', 'XSS: script tag' ),
				'xss_event'       => array( 'xss',  'qpcj', '/<[a-z][^>]*?[\s\/"\'](?:on(?:error|load|mouseover|focus|blur|click|animationstart|begin|toggle|pointer\w+|key\w+))\s*=/', 'XSS: event handler' ),
				'xss_js_uri'      => array( 'xss',  'qpcj', '/(?:^|[\s"\'=(])(?:javascript|vbscript|livescript)\s*:/', 'XSS: javascript: URL' ),
				'xss_tags'        => array( 'xss',  'qcj',  '/<\s*(?:iframe|object|embed|svg|math|base|meta|frameset|applet|form)\b/', 'XSS: dangerous tag' ),
				'lfi_traversal'   => array( 'lfi',  'qpcju', '/(?:\.\.[\/\\\\]){2,}|(?:^|[\/\\\\])\.\.[\/\\\\](?:etc|proc|windows|wp-config)/', 'Path traversal' ),
				'lfi_sensitive'   => array( 'lfi',  'qpcj', '/(?:\/etc\/(?:passwd|shadow|hosts)|\/proc\/self\/(?:environ|cmdline|fd)|wp-config\.php|\.htpasswd|(?:boot|win)\.ini)\b/', 'Access to a sensitive file' ),
				'lfi_wrapper'     => array( 'lfi',  'qpcj', '/\b(?:php|phar|zip|data|expect|glob|zlib|compress\.\w+):\/\//', 'PHP stream wrapper' ),
				'rce_php_tag'     => array( 'rce',  'qpcj', '/<\?(?:php|=)/', 'PHP code in request' ),
				'rce_functions'   => array( 'rce',  'qpcj', '/\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|create_function|call_user_func(?:_array)?|file_put_contents|base64_decode)\s*\(\s*[\'"$`]/', 'PHP function injection' ),
				'rce_shell'       => array( 'rce',  'qcj',  '/(?:(?:;|\|\||&&|\|)\s*(?:wget|curl|fetch)\s+(?:-\w+\s+)*(?:https?|ftp):|(?:`|\$\()\s*(?:id|whoami|uname|cat|wget|curl|bash|sh)\b|\b(?:bash|sh)\s+-[ci]\s|\/dev\/tcp\/)/', 'Shell command injection' ),
				'rce_object'      => array( 'rce',  'qpcj', '/\b[oc]:\d+:"[a-z_\\\\][a-z0-9_\\\\]*":\d+:\{/', 'PHP object injection' ),
				'rce_template'    => array( 'rce',  'qcj',  '/\{\{\s*[^}]*(?:__class__|__globals__|_self\.env|constructor\.constructor)[^}]*\}\}/', 'Template injection' ),
				'path_sensitive'  => array( 'paths', 'u',   '/\/(?:\.env(?:\.\w+)?|\.git\/|\.svn\/|\.hg\/|\.ds_store|\.aws\/|\.ssh\/|composer\.(?:json|lock)|wp-config\.php[.~_-]\w*|wp-config\.(?:bak|old|txt|orig|save)|phpinfo\.php|info\.php|adminer[\w.-]*\.php|(?:backup|dump|database|db)\.(?:sql|zip|tar|tgz|gz)|id_rsa|\.bash_history)(?:$|[\/?])/', 'Scan for secret or backup files' ),
				'path_scanner'    => array( 'paths', 'u',   '/\/(?:wp-content\/plugins\/[\w-]+\/(?:vendor\/phpunit\/|readme\.txt$)|cgi-bin\/|shell\.php|wso\.php|alfa\w*\.php|c99\.php|r57\.php|xmlrpc\.php\.\w+|wp-admin\/install\.php)/', 'Vulnerability scanner path' ),
				'bot_scanner'     => array( 'bots', 'a',    '/(?:sqlmap|nikto|wpscan|nmap|masscan|zgrab|nuclei|acunetix|netsparker|dirbuster|gobuster|ffuf|feroxbuster|wfuzz|hydra|jaeles|whatweb|openvas|nessus|arachni|w3af|commix|xsstrike|skipfish)/', 'Known attack tool' ),
			);
		}

		/* -----------------------------------------------------------------
		 * Entry point
		 * --------------------------------------------------------------- */

		public function run() {
			if ( 'off' === $this->cfg['mode'] || ( defined( 'WP_CLI' ) && WP_CLI ) || PHP_SAPI === 'cli' ) {
				return;
			}
			$this->ip = $this->client_ip();

			if ( $this->ip_in_list( $this->ip, (array) $this->cfg['ip_whitelist'] ) ) {
				return;
			}
			$this->bypass = $this->read_bypass_cookie();

			// The manual blacklist applies even in learning mode; automatic blocks only exist in protect mode.
			if ( $this->ip_in_list( $this->ip, (array) $this->cfg['ip_blacklist'] ) ) {
				$this->deny( 'ip_blacklist', 'IP on the blocklist', '', '', true );
			}
			$block = $this->active_block( $this->ip );
			if ( $block ) {
				$this->deny( 'ip_blocked', 'IP temporarily blocked: ' . $block, '', '', true, false );
			}
			if ( $this->cfg['countries'] && ! empty( $_SERVER['HTTP_CF_IPCOUNTRY'] ) && 'full' !== $this->bypass ) {
				$cc = strtoupper( substr( (string) $_SERVER['HTTP_CF_IPCOUNTRY'], 0, 2 ) );
				if ( in_array( $cc, (array) $this->cfg['countries'], true ) ) {
					$this->deny( 'country', 'Country blocked: ' . $cc, '', '' );
				}
			}

			if ( 'full' !== $this->bypass ) {
				$this->rate_limit();
				$this->check_script_location();
				$this->check_uploads();
				$this->check_rules();
			}
		}

		/* -----------------------------------------------------------------
		 * Checks
		 * --------------------------------------------------------------- */

		private function rate_limit() {
			$limit = (int) $this->cfg['rate_limit'];
			if ( $limit <= 0 ) {
				return;
			}
			$file = $this->dir . 'rate/' . md5( $this->ip );
			$now  = time();
			$data = $this->read_json( $file );
			if ( ! $data || $now - (int) $data['t'] >= 60 ) {
				$data = array( 't' => $now, 'n' => 0 );
			}
			$data['n']++;
			$this->write_json( $file, $data );
			if ( $data['n'] > $limit ) {
				$this->block_ip( max( 1, (int) $this->cfg['rate_block_min'] ), 'rate limit' );
				$this->deny( 'rate_limit', 'More than ' . $limit . ' requests per minute', '', '' );
			}
		}

		/** PHP must never run from the uploads folder. */
		private function check_script_location() {
			if ( empty( $this->cfg['uploads_path'] ) || empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
				return;
			}
			$script  = str_replace( '\\', '/', (string) $_SERVER['SCRIPT_FILENAME'] );
			$uploads = rtrim( str_replace( '\\', '/', (string) $this->cfg['uploads_path'] ), '/' ) . '/';
			if ( 0 === strpos( $script, $uploads ) && $this->group_on( 'upload' ) ) {
				$this->hit( 'upload_exec_php', 'upload', 'PHP file executed inside uploads', 'script', $script );
			}
		}

		private function check_uploads() {
			if ( empty( $_FILES ) || ! $this->group_on( 'upload' ) ) {
				return;
			}
			foreach ( $this->flatten_files( $_FILES ) as $f ) {
				$name = strtolower( (string) $f['name'] );
				$base = basename( $name );
				if ( preg_match( '/\.(?:php\d?|phtml|phar|pht|phps|shtml|cgi|pl|asp|aspx|jsp)(?:\.|$)/', $base ) || in_array( $base, array( '.htaccess', '.user.ini', 'php.ini', 'web.config' ), true ) ) {
					$this->hit( 'upload_exec', 'upload', 'Upload of an executable file', 'file', $base );
				}
				if ( ! empty( $f['tmp_name'] ) && is_file( $f['tmp_name'] ) && ! preg_match( '/\.zip$/', $base ) ) {
					$head = (string) @file_get_contents( $f['tmp_name'], false, null, 0, 8192 );
					if ( preg_match( '/<\?(?:php|=)|<\?\s/i', $head ) ) {
						$this->hit( 'upload_php_content', 'upload', 'Uploaded file contains PHP code', 'file', $base );
					}
				}
			}
		}

		private function check_rules() {
			$targets = array(
				'q' => $this->flatten( $_GET, 'GET' ),
				'p' => $this->flatten( $_POST, 'POST' ),
				'c' => $this->flatten( $this->filtered_cookies(), 'COOKIE' ),
				'u' => array( 'URI' => $this->uri_path() ),
				'a' => array( 'User-Agent' => isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '' ),
				'j' => $this->json_body(),
			);
			// Query string as a whole catches attacks split across parameters.
			if ( ! empty( $_SERVER['QUERY_STRING'] ) ) {
				$targets['q']['QUERY_STRING'] = (string) $_SERVER['QUERY_STRING'];
			}
			if ( $this->cfg['block_generic_clients'] && $this->group_on( 'bots' ) ) {
				$ua = strtolower( $targets['a']['User-Agent'] );
				if ( '' === $ua || preg_match( '/^(?:curl|wget|python-requests|python-urllib|go-http-client|java\/|libwww-perl|okhttp|httpclient|scrapy)/', $ua ) ) {
					$this->hit( 'bot_generic', 'bots', 'Script client or empty User-Agent', 'User-Agent', $ua );
				}
			}

			$path = $this->uri_path();
			foreach ( self::rules() as $id => $rule ) {
				list( $group, $where, $regex, $label ) = $rule;
				if ( ! $this->group_on( $group ) || ( 'xss' === $this->bypass && 'xss' === $group ) ) {
					continue;
				}
				foreach ( str_split( $where ) as $t ) {
					foreach ( $targets[ $t ] as $param => $raw ) {
						if ( '' === $raw || $this->excepted( $id, $path, $param ) ) {
							continue;
						}
						$value = $this->normalize( $raw, 'u' === $t );
						if ( preg_match( $regex, $value, $m ) ) {
							$this->hit( $id, $group, $label, $param, $m[0] );
							break 2;
						}
					}
				}
			}
		}

		/* -----------------------------------------------------------------
		 * Decisions
		 * --------------------------------------------------------------- */

		private function hit( $rule, $group, $label, $param, $match ) {
			if ( 'learning' === $this->cfg['mode'] ) {
				$this->log( $rule, $group, $label, $param, $match, 'logged' );
				return;
			}
			$this->count_for_autoblock();
			$this->deny( $rule, $label, $param, $match, false, true, $group );
		}

		private function deny( $rule, $label, $param, $match, $always = false, $log = true, $group = '' ) {
			if ( 'learning' === $this->cfg['mode'] && ! $always ) {
				$this->log( $rule, $group, $label, $param, $match, 'logged' );
				return;
			}
			$ref = substr( md5( uniqid( '', true ) ), 0, 10 );
			if ( $log ) {
				$this->log( $rule, $group, $label, $param, $match, 'blocked', $ref );
			}
			if ( ! headers_sent() ) {
				http_response_code( 'rate_limit' === $rule ? 429 : 403 );
				header( 'Content-Type: text/html; charset=utf-8' );
				header( 'Cache-Control: no-store, no-cache, must-revalidate, max-age=0' );
				header( 'X-Robots-Tag: noindex' );
			}
			echo '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>Access denied</title>'
				. '<style>body{font-family:system-ui,sans-serif;max-width:560px;margin:12vh auto;padding:0 20px;color:#1d2327}h1{font-size:22px}code{background:#f0f0f1;padding:2px 6px}</style></head><body>'
				. '<h1>Access denied</h1><p>This request was blocked by the site&#39;s security firewall.</p>'
				. '<p>If you think this is a mistake, contact the site owner and give them this reference: <code>' . htmlspecialchars( $ref, ENT_QUOTES ) . '</code></p></body></html>';
			exit;
		}

		private function count_for_autoblock() {
			$limit = (int) $this->cfg['autoblock_hits'];
			if ( $limit <= 0 ) {
				return;
			}
			$file = $this->dir . 'hits/' . md5( $this->ip );
			$now  = time();
			$data = $this->read_json( $file );
			if ( ! $data || $now - (int) $data['t'] >= 600 ) {
				$data = array( 't' => $now, 'n' => 0 );
			}
			$data['n']++;
			$this->write_json( $file, $data );
			if ( $data['n'] >= $limit ) {
				$this->block_ip( max( 1, (int) $this->cfg['autoblock_min'] ), 'repeated attacks' );
				@unlink( $file );
			}
		}

		public function block_ip( $minutes, $reason ) {
			$this->write_json(
				$this->dir . 'blocks/' . md5( $this->ip ),
				array(
					'ip'     => $this->ip,
					'until'  => time() + 60 * $minutes,
					'reason' => $reason,
				)
			);
		}

		private function active_block( $ip ) {
			$file = $this->dir . 'blocks/' . md5( $ip );
			if ( ! is_file( $file ) ) {
				return '';
			}
			$data = $this->read_json( $file );
			if ( ! $data || (int) $data['until'] < time() ) {
				@unlink( $file );
				return '';
			}
			return (string) $data['reason'];
		}

		/* -----------------------------------------------------------------
		 * Helpers
		 * --------------------------------------------------------------- */

		private function group_on( $group ) {
			return in_array( $group, (array) $this->cfg['groups'], true );
		}

		private function excepted( $rule, $path, $param ) {
			foreach ( (array) $this->cfg['exceptions'] as $ex ) {
				if ( isset( $ex['rule'] ) && $ex['rule'] !== $rule && '*' !== $ex['rule'] ) {
					continue;
				}
				if ( ! empty( $ex['path'] ) && 0 !== strpos( $path, $ex['path'] ) ) {
					continue;
				}
				// The whole query string is checked too; a GET field exception covers it.
				if ( ! empty( $ex['param'] ) && $ex['param'] !== $param && ! ( 'QUERY_STRING' === $param && 0 === strpos( $ex['param'], 'GET[' ) ) ) {
					continue;
				}
				return true;
			}
			return false;
		}

		/** Decode the usual evasion layers so one regex catches many spellings. */
		private function normalize( $value, $is_path = false ) {
			$v = (string) $value;
			if ( strlen( $v ) > 65536 ) {
				$v = substr( $v, 0, 65536 );
			}
			for ( $i = 0; $i < 2; $i++ ) {
				$d = rawurldecode( $v );
				if ( $d === $v ) {
					break;
				}
				$v = $d;
			}
			$v = html_entity_decode( $v, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
			$v = str_replace( array( "\0", "\r" ), '', $v );
			if ( ! $is_path ) {
				// SQL comments used to split keywords: UN/**/ION.
				$v = preg_replace( '/\/\*!?\d*|\*\//', ' ', $v );
			}
			return strtolower( (string) $v );
		}

		private function flatten( $data, $prefix, $depth = 0 ) {
			$out = array();
			if ( ! is_array( $data ) || $depth > 6 ) {
				return $out;
			}
			foreach ( $data as $k => $v ) {
				$name = $prefix . '[' . $k . ']';
				if ( is_array( $v ) ) {
					$out += $this->flatten( $v, $name, $depth + 1 );
				} elseif ( is_scalar( $v ) ) {
					$out[ $name ] = (string) $v;
					// Keys can carry payloads too.
					if ( ! is_int( $k ) && strlen( (string) $k ) > 20 ) {
						$out[ $name . '#key' ] = (string) $k;
					}
				}
			}
			return $out;
		}

		private function flatten_files( $files ) {
			$out = array();
			foreach ( $files as $f ) {
				if ( ! isset( $f['name'] ) ) {
					continue;
				}
				if ( is_array( $f['name'] ) ) {
					array_walk_recursive(
						$f['name'],
						function ( $n, $k ) use ( &$out ) {
							$out[] = array( 'name' => $n, 'tmp_name' => '' );
						}
					);
					if ( is_array( $f['tmp_name'] ) ) {
						$i = 0;
						array_walk_recursive(
							$f['tmp_name'],
							function ( $t ) use ( &$out, &$i ) {
								if ( isset( $out[ $i ] ) ) {
									$out[ $i ]['tmp_name'] = $t;
								}
								$i++;
							}
						);
					}
				} else {
					$out[] = array( 'name' => $f['name'], 'tmp_name' => $f['tmp_name'] ?? '' );
				}
			}
			return $out;
		}

		/** WordPress and WooCommerce session cookies hold hashes, not user text: skip them. */
		private function filtered_cookies() {
			$out = array();
			foreach ( (array) $_COOKIE as $k => $v ) {
				if ( preg_match( '/^(?:wordpress_(?:logged_in_|sec_|test_cookie)|wp-settings|wp_woocommerce_session_|woocommerce_(?:items_in_cart|cart_hash)|nfp_lg_waf)/', (string) $k ) ) {
					continue;
				}
				$out[ $k ] = $v;
			}
			return $out;
		}

		private function json_body() {
			$type = isset( $_SERVER['CONTENT_TYPE'] ) ? strtolower( (string) $_SERVER['CONTENT_TYPE'] ) : '';
			if ( false === strpos( $type, 'json' ) ) {
				return array();
			}
			$raw = (string) @file_get_contents( 'php://input', false, null, 0, 262144 );
			$data = json_decode( $raw, true );
			return is_array( $data ) ? $this->flatten( $data, 'JSON' ) : array( 'JSON' => $raw );
		}

		private function uri_path() {
			$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '/';
			$q   = strpos( $uri, '?' );
			return false === $q ? $uri : substr( $uri, 0, $q );
		}

		private function client_ip() {
			$src = in_array( $this->cfg['ip_source'], array( 'REMOTE_ADDR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ), true ) ? $this->cfg['ip_source'] : 'REMOTE_ADDR';
			$ip  = '';
			if ( ! empty( $_SERVER[ $src ] ) ) {
				$parts = explode( ',', (string) $_SERVER[ $src ] );
				$ip    = trim( $parts[0] );
			}
			if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) && ! empty( $_SERVER['REMOTE_ADDR'] ) ) {
				$ip = (string) $_SERVER['REMOTE_ADDR'];
			}
			return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '0.0.0.0';
		}

		public function ip_in_list( $ip, array $list ) {
			$ip_bin = @inet_pton( $ip );
			if ( false === $ip_bin ) {
				return false;
			}
			foreach ( $list as $entry ) {
				$entry = trim( (string) $entry );
				if ( '' === $entry ) {
					continue;
				}
				if ( false === strpos( $entry, '/' ) ) {
					if ( @inet_pton( $entry ) === $ip_bin ) {
						return true;
					}
					continue;
				}
				list( $net, $bits ) = explode( '/', $entry, 2 );
				$net_bin = @inet_pton( $net );
				if ( false === $net_bin || strlen( $net_bin ) !== strlen( $ip_bin ) ) {
					continue;
				}
				$bits  = (int) $bits;
				$bytes = intdiv( $bits, 8 );
				$rest  = $bits % 8;
				if ( substr( $ip_bin, 0, $bytes ) !== substr( $net_bin, 0, $bytes ) ) {
					continue;
				}
				if ( 0 === $rest ) {
					return true;
				}
				$mask = chr( ( 0xff << ( 8 - $rest ) ) & 0xff );
				if ( ( $ip_bin[ $bytes ] & $mask ) === ( $net_bin[ $bytes ] & $mask ) ) {
					return true;
				}
			}
			return false;
		}

		/**
		 * Signed cookie set by the plugin for logged-in users who may post HTML/code.
		 * Format: user_id|expires|level|hmac. Level 'full' (administrators) skips all rules,
		 * 'xss' (editors and others with unfiltered_html) skips only the XSS rules.
		 */
		private function read_bypass_cookie() {
			if ( empty( $this->cfg['secret'] ) || empty( $_COOKIE['nfp_lg_waf'] ) ) {
				return '';
			}
			$parts = explode( '|', (string) $_COOKIE['nfp_lg_waf'] );
			if ( 4 !== count( $parts ) ) {
				return '';
			}
			list( $uid, $exp, $level, $mac ) = $parts;
			if ( (int) $exp < time() || ! in_array( $level, array( 'full', 'xss' ), true ) ) {
				return '';
			}
			$expect = hash_hmac( 'sha256', $uid . '|' . $exp . '|' . $level, $this->cfg['secret'] );
			return hash_equals( $expect, $mac ) ? $level : '';
		}

		private function log( $rule, $group, $label, $param, $match, $action, $ref = '' ) {
			$line = array(
				't'      => time(),
				'ip'     => $this->ip,
				'rule'   => $rule,
				'group'  => $group,
				'label'  => $label,
				'param'  => substr( (string) $param, 0, 100 ),
				'match'  => substr( (string) $match, 0, 160 ),
				'action' => $action,
				'ref'    => $ref,
				'method' => isset( $_SERVER['REQUEST_METHOD'] ) ? substr( (string) $_SERVER['REQUEST_METHOD'], 0, 10 ) : '',
				'uri'    => isset( $_SERVER['REQUEST_URI'] ) ? substr( (string) $_SERVER['REQUEST_URI'], 0, 300 ) : '',
				'ua'     => isset( $_SERVER['HTTP_USER_AGENT'] ) ? substr( (string) $_SERVER['HTTP_USER_AGENT'], 0, 200 ) : '',
			);
			@file_put_contents( $this->dir . 'log/' . gmdate( 'Ymd' ) . '.jsonl', json_encode( $line ) . "\n", FILE_APPEND | LOCK_EX );
		}

		private function read_json( $file ) {
			if ( ! is_file( $file ) ) {
				return null;
			}
			$d = json_decode( (string) @file_get_contents( $file ), true );
			return is_array( $d ) ? $d : null;
		}

		private function write_json( $file, $data ) {
			$dir = dirname( $file );
			if ( ! is_dir( $dir ) ) {
				@mkdir( $dir, 0755, true );
			}
			@file_put_contents( $file, json_encode( $data ), LOCK_EX );
		}
	}
endif;
