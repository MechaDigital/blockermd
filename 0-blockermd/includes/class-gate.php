<?php
/**
 * The front door. Runs while the plugin file is loading (before the theme and
 * most plugins), so a turned-away request costs very little.
 *
 * Rules, in order:
 *   0. admin-ajax           -> no action: WP's own 400 "0" early; else count (both modes)
 *   1. allow list           -> skip everything (incl. signed loopbacks)
 *   2. active ban           -> 403
 *   3. scanner probe path   -> 403 + score
 *   3b. user enumeration    -> 403 + score (anonymous only)
 *   4. login brute force    -> 429 while locked out
 *   5. crawler controls     -> 403 (block list / bot oEmbed) or 429 (rate limit)
 *   6. odd query strings    -> score only
 * Later in the request: 404s on page loads add score (not background
 *   fetches, not "Paths never scored"), failed logins count toward lockout.
 */

defined( 'ABSPATH' ) || exit;

class BlockerMD_Gate {

	const GENERIC_BOT = '/bot|crawl|spider|slurp|scrapy|python-requests|curl\/|wget|go-http-client|httpclient|libwww|okhttp|headless/i';

	// Link-preview services that legitimately use oEmbed (Slack/Discord unfurls etc.).
	const OEMBED_FRIENDS = '/slackbot|discordbot|twitterbot|facebookexternalhit|linkedinbot|whatsapp|telegrambot|iframely|embedly|skypeuripreview|pinterestbot|redditbot|mastodon/i';

	// Signed header on the site's own loopback requests (Action Scheduler,
	// cron spawn, Site Health) so they're never scored as outside visitors.
	const LOOPBACK_HEADER = 'X-BlockerMD-Loopback';
	const LOOPBACK_MAX_AGE = 300; // seconds

	/** @var string|null */
	private static $ip = null;

	/** @var bool|null */
	private static $loopback = null;

	public static function run() {
		if ( self::should_skip() ) {
			return;
		}

		$ip     = self::client_ip();
		$path   = self::request_path();
		$query  = isset( $_SERVER['QUERY_STRING'] ) ? (string) $_SERVER['QUERY_STRING'] : '';
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) $_SERVER['REQUEST_METHOD'] ) : 'GET';
		$ua     = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';

		// 0. admin-ajax: answer action-less requests early, count the rest.
		// Runs for everyone (allow-listed too) and in both modes; never blocks.
		BlockerMD_Ajax::handle_request( $ip, $ua );

		if ( '' === $ip || self::is_allowed_ip( $ip ) ) {
			return;
		}

		// 2. Active ban. The login page stays reachable so a banned admin can
		// log in, which trusts their IP and lifts the ban (see on_admin_login).
		// Brute force on the login page is still handled by rule 4.
		if ( BlockerMD_Store::get( 'ban:' . $ip ) && 'wp-login.php' !== strtolower( basename( $path ) ) ) {
			self::deny( 403, 'banned', $ip, $path, $ua );
		}

		// 3. Scanner probes.
		if ( self::is_probe( $path ) ) {
			self::add_score( $ip, (int) BlockerMD_Settings::get( 'probe_points' ), 'probe', $path, $ua );
			self::deny( 403, 'probe', $ip, $path, $ua );
		}

		// 3b. User enumeration. Bots list usernames via the REST users endpoint
		// or ?author=N redirects, then brute-force them. Each lookup is a full,
		// uncached WP boot. Visitors with a login cookie are left alone (the
		// block editor uses this endpoint); WP still checks their permissions.
		if ( BlockerMD_Settings::get( 'block_user_enum' ) && ! self::has_login_cookie() && self::is_user_enum( $path, $query ) ) {
			self::add_score( $ip, (int) BlockerMD_Settings::get( 'probe_points' ), 'user_enum', $path, $ua );
			self::deny( 403, 'user_enum', $ip, $path, $ua );
		}

		// 4. Login brute force.
		$is_login = self::is_login_endpoint( $path );
		if ( $is_login ) {
			if ( BlockerMD_Store::get( 'lock:' . $ip ) ) {
				self::deny( 429, 'login_locked', $ip, $path, $ua, (int) BlockerMD_Settings::get( 'login_lockout_minutes' ) * 60 );
			}
			if ( 'POST' === $method ) {
				$window = (int) BlockerMD_Settings::get( 'login_post_window' );
				$posts  = BlockerMD_Store::incr( 'lpost:' . $ip, 1, $window );
				if ( $posts > (int) BlockerMD_Settings::get( 'login_max_posts' ) ) {
					self::lock_login( $ip );
					self::deny( 429, 'login_flood', $ip, $path, $ua, (int) BlockerMD_Settings::get( 'login_lockout_minutes' ) * 60 );
				}
			}
		}

		// 5. Crawlers.
		if ( '' !== $ua ) {
			$blocked = self::match_ua( $ua, BlockerMD_Settings::lines( 'bot_block_list' ) );
			if ( null !== $blocked ) {
				self::deny( 403, 'bot_blocked', $ip, $path, $ua );
			}

			if ( BlockerMD_Settings::get( 'block_bot_oembed' ) && self::is_oembed( $path, $query ) && preg_match( self::GENERIC_BOT, $ua ) && ! preg_match( self::OEMBED_FRIENDS, $ua ) ) {
				self::deny( 403, 'bot_oembed', $ip, $path, $ua );
			}

			$limited = self::match_ua( $ua, BlockerMD_Settings::lines( 'bot_limit_list' ) );
			if ( null !== $limited ) {
				$bucket = 'bot:' . strtolower( $limited ) . ':' . (int) floor( time() / 60 );
				$hits   = BlockerMD_Store::incr( $bucket, 1, 70 );
				if ( $hits > (int) BlockerMD_Settings::get( 'bot_limit_per_minute' ) ) {
					self::deny( 429, 'bot_rate', $ip, $path, $ua, 60 );
				}
			}
		}

		// 6. Odd cache-busting query strings (e.g. "?1eaae7=84115") on non-content URLs.
		if ( '' !== $query && self::is_odd_query( $path, $query ) ) {
			self::add_score( $ip, (int) BlockerMD_Settings::get( 'odd_query_points' ), 'odd_query', $path, $ua );
		}
	}

	public static function register_late_hooks() {
		add_action( 'template_redirect', array( __CLASS__, 'on_template_redirect' ), 0 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ) );
		add_action( 'xmlrpc_login_error', array( __CLASS__, 'on_login_failed' ) );
		add_action( 'wp_login', array( __CLASS__, 'on_admin_login' ), 10, 2 );
		add_filter( 'http_request_args', array( __CLASS__, 'sign_loopback' ), 10, 2 );
	}

	/**
	 * Add a short-lived HMAC to outgoing requests aimed at this site's own
	 * host. Keyed with AUTH_KEY from wp-config, so it can't be forged from
	 * outside and needs no IP detection (works behind Cloudflare too).
	 */
	public static function sign_loopback( $args, $url ) {
		$key  = self::loopback_key();
		$host = strtolower( (string) parse_url( (string) $url, PHP_URL_HOST ) );
		if ( '' === $key || '' === $host ) {
			return $args;
		}
		$own = array(
			strtolower( (string) parse_url( home_url(), PHP_URL_HOST ) ),
			strtolower( (string) parse_url( site_url(), PHP_URL_HOST ) ),
		);
		if ( ! in_array( $host, $own, true ) ) {
			return $args;
		}
		$ts = (string) time();
		if ( ! isset( $args['headers'] ) || ! is_array( $args['headers'] ) ) {
			$args['headers'] = array();
		}
		$args['headers'][ self::LOOPBACK_HEADER ] = $ts . '.' . hash_hmac( 'sha256', 'bmd-loopback|' . $ts . '|' . $host, $key );
		return $args;
	}

	/** True when this request carries a valid loopback signature. */
	public static function is_loopback() {
		if ( null !== self::$loopback ) {
			return self::$loopback;
		}
		self::$loopback = false;
		$key = self::loopback_key();
		$sig = isset( $_SERVER['HTTP_X_BLOCKERMD_LOOPBACK'] ) ? (string) $_SERVER['HTTP_X_BLOCKERMD_LOOPBACK'] : '';
		if ( '' === $key || ! preg_match( '/^(\d{9,11})\.([a-f0-9]{64})$/', $sig, $m ) ) {
			return false;
		}
		if ( abs( time() - (int) $m[1] ) > self::LOOPBACK_MAX_AGE ) {
			return false;
		}
		$host = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( preg_replace( '/:\d+$/', '', (string) $_SERVER['HTTP_HOST'] ) ) : '';
		$want = hash_hmac( 'sha256', 'bmd-loopback|' . $m[1] . '|' . $host, $key );
		self::$loopback = hash_equals( $want, $m[2] );
		return self::$loopback;
	}

	private static function loopback_key() {
		return ( defined( 'AUTH_KEY' ) && is_string( AUTH_KEY ) && strlen( AUTH_KEY ) >= 32 ) ? AUTH_KEY : '';
	}

	/** 404s add to the client's score. */
	public static function on_template_redirect() {
		if ( ! is_404() || self::should_skip() || is_user_logged_in() ) {
			return;
		}
		$ip = self::client_ip();
		if ( '' === $ip || self::is_allowed_ip( $ip ) ) {
			return;
		}
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';
		// Rate-limited crawlers are handled by their allowance; a stale link
		// they follow shouldn't get them banned (v0.4.1, GPTBot on jewellhardwoods).
		if ( '' !== $ua && null !== self::match_ua( $ua, BlockerMD_Settings::lines( 'bot_limit_list' ) ) ) {
			return;
		}
		// Only page loads count (v0.4.3). Embedded widgets (Dutchie menus etc.)
		// poll endpoints that 404 in the background; real visitors were banned
		// for sitting on a page. Scanners still score: they don't send the
		// browser's fetch headers, and probe paths are scored separately.
		if ( self::is_background_request() ) {
			return;
		}
		self::add_score( $ip, (int) BlockerMD_Settings::get( 'not_found_points' ), 'not_found', self::request_path(), $ua );
	}

	public static function on_login_failed() {
		$ip = self::client_ip();
		if ( '' === $ip || self::is_allowed_ip( $ip ) ) {
			return;
		}
		$fails = BlockerMD_Store::incr( 'lfail:' . $ip, 1, (int) BlockerMD_Settings::get( 'login_failure_window' ) );
		if ( $fails >= (int) BlockerMD_Settings::get( 'login_max_failures' ) ) {
			$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '';
			if ( BlockerMD_Settings::enforcing() ) {
				self::lock_login( $ip );
			}
			BlockerMD_Log::write( $ip, 'login_failures', BlockerMD_Settings::enforcing() ? 'lock' : 'log', self::request_path(), $ua );
		}
	}

	/* ------------------------------------------------------------------ */

	private static function should_skip() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( 'cli' === PHP_SAPI ) {
			return true;
		}
		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			return true;
		}
		return false;
	}

	private static function lock_login( $ip ) {
		BlockerMD_Store::set( 'lock:' . $ip, 1, (int) BlockerMD_Settings::get( 'login_lockout_minutes' ) * 60 );
	}

	private static function add_score( $ip, $points, $rule, $path, $ua ) {
		if ( $points <= 0 ) {
			return;
		}
		// "Paths never scored" (v0.4.3) covers 404 and odd-query points only;
		// probes and user enumeration always score.
		if ( in_array( $rule, array( 'not_found', 'odd_query' ), true ) && self::is_unscored_path( $path ) ) {
			return;
		}
		$score = BlockerMD_Store::incr( 'score:' . $ip, $points, (int) BlockerMD_Settings::get( 'score_window' ) );
		if ( $score >= (int) BlockerMD_Settings::get( 'score_threshold' ) ) {
			if ( BlockerMD_Settings::enforcing() ) {
				$ttl = (int) BlockerMD_Settings::get( 'ban_minutes' ) * 60;
				if ( BlockerMD_Store::add( 'ban:' . $ip, 1, $ttl ) ) {
					BlockerMD_Log::write( $ip, 'ban:' . $rule, 'ban', $path, $ua );
				}
			} elseif ( BlockerMD_Store::add( 'wouldban:' . $ip, 1, (int) BlockerMD_Settings::get( 'score_window' ) ) ) {
				BlockerMD_Log::write( $ip, 'ban:' . $rule, 'log', $path, $ua );
			}
		}
	}

	/**
	 * Turn the request away (or, in log-only mode, just record it).
	 */
	private static function deny( $code, $rule, $ip, $path, $ua, $retry_after = 0 ) {
		$enforce = BlockerMD_Settings::enforcing();
		BlockerMD_Log::write( $ip, $rule, $enforce ? ( 429 === $code ? 'limit' : 'block' ) : 'log', $path, $ua );

		if ( ! $enforce ) {
			return;
		}

		if ( ! headers_sent() ) {
			http_response_code( $code );
			header( 'Content-Type: text/plain; charset=utf-8' );
			header( 'Cache-Control: no-store, max-age=0' );
			header( 'X-Robots-Tag: noindex' );
			if ( $retry_after > 0 ) {
				header( 'Retry-After: ' . (int) $retry_after );
			}
		}
		echo 429 === $code ? 'Too Many Requests' : 'Forbidden';
		exit;
	}

	/* ------------------------------------------------------------------ */

	public static function client_ip() {
		if ( null !== self::$ip ) {
			return self::$ip;
		}
		$remote = isset( $_SERVER['REMOTE_ADDR'] ) ? trim( (string) $_SERVER['REMOTE_ADDR'] ) : '';
		$ip     = $remote;

		// Only trust forwarding headers when the direct peer is a local proxy
		// (Cloudways puts Nginx/Varnish in front of PHP on the same box).
		if ( '' === $remote || self::is_private_ip( $remote ) ) {
			foreach ( array( 'HTTP_X_REAL_IP', 'HTTP_X_FORWARDED_FOR' ) as $h ) {
				if ( empty( $_SERVER[ $h ] ) ) {
					continue;
				}
				foreach ( explode( ',', (string) $_SERVER[ $h ] ) as $cand ) {
					$cand = trim( $cand );
					if ( filter_var( $cand, FILTER_VALIDATE_IP ) && ! self::is_private_ip( $cand ) ) {
						$ip = $cand;
						break 2;
					}
				}
			}
		}

		self::$ip = filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
		return self::$ip;
	}

	private static function is_private_ip( $ip ) {
		return ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * An administrator just logged in: trust this IP for a while and wipe any
	 * ban, lockout or score it had. Covers admins whose IP changes often.
	 */
	public static function on_admin_login( $user_login, $user ) {
		if ( ! BlockerMD_Settings::get( 'trust_on_login' ) || ! $user instanceof WP_User || ! user_can( $user, 'manage_options' ) ) {
			return;
		}
		$ip = self::client_ip();
		if ( '' === $ip || self::is_private_ip( $ip ) ) {
			return;
		}
		$trusted        = self::trusted_ips();
		$trusted[ $ip ] = time() + (int) BlockerMD_Settings::get( 'trust_days' ) * DAY_IN_SECONDS;
		arsort( $trusted );
		$trusted = array_slice( $trusted, 0, 20, true ); // Keep the 20 most recent.
		update_option( 'blockermd_trusted', $trusted, true );

		foreach ( array( 'ban:', 'lock:', 'score:', 'lfail:', 'lpost:', 'wouldban:' ) as $prefix ) {
			BlockerMD_Store::delete( $prefix . $ip );
		}
		BlockerMD_Log::write( $ip, 'trusted_login', 'trust', self::request_path(), isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) $_SERVER['HTTP_USER_AGENT'] : '' );
	}

	/** Trusted IPs that have not expired, as ip => expiry timestamp. */
	public static function trusted_ips() {
		$list = get_option( 'blockermd_trusted', array() );
		if ( ! is_array( $list ) ) {
			return array();
		}
		$now = time();
		foreach ( $list as $ip => $expires ) {
			if ( (int) $expires < $now ) {
				unset( $list[ $ip ] );
			}
		}
		return $list;
	}

	private static function is_allowed_ip( $ip ) {
		if ( self::is_private_ip( $ip ) ) {
			return true; // Loopback health checks, server-side cron, etc.
		}
		if ( self::is_loopback() ) {
			return true; // The site calling itself from the server's public IP.
		}
		if ( BlockerMD_Settings::get( 'trust_on_login' ) && isset( self::trusted_ips()[ $ip ] ) ) {
			return true;
		}
		foreach ( BlockerMD_Settings::lines( 'allow_ips' ) as $allowed ) {
			if ( $allowed === $ip || self::ip_in_cidr( $ip, $allowed ) ) {
				return true;
			}
		}
		return false;
	}

	private static function ip_in_cidr( $ip, $cidr ) {
		if ( false === strpos( $cidr, '/' ) ) {
			return false;
		}
		list( $subnet, $bits ) = explode( '/', $cidr, 2 );
		$ip_bin  = @inet_pton( $ip );
		$sub_bin = @inet_pton( $subnet );
		if ( false === $ip_bin || false === $sub_bin || strlen( $ip_bin ) !== strlen( $sub_bin ) ) {
			return false;
		}
		$bits  = (int) $bits;
		$bytes = intdiv( $bits, 8 );
		$rem   = $bits % 8;
		if ( substr( $ip_bin, 0, $bytes ) !== substr( $sub_bin, 0, $bytes ) ) {
			return false;
		}
		if ( 0 === $rem ) {
			return true;
		}
		$mask = chr( ( 0xff << ( 8 - $rem ) ) & 0xff );
		return ( $ip_bin[ $bytes ] & $mask ) === ( $sub_bin[ $bytes ] & $mask );
	}

	/**
	 * True for a browser's background request (fetch/XHR, manifest, image,
	 * script...) rather than a page load. Uses the Sec-Fetch-* headers every
	 * current browser sends, plus X-Requested-With and static-file extensions.
	 */
	public static function is_background_request() {
		$mode = isset( $_SERVER['HTTP_SEC_FETCH_MODE'] ) ? strtolower( (string) $_SERVER['HTTP_SEC_FETCH_MODE'] ) : '';
		if ( '' !== $mode && 'navigate' !== $mode ) {
			return true;
		}
		$dest = isset( $_SERVER['HTTP_SEC_FETCH_DEST'] ) ? strtolower( (string) $_SERVER['HTTP_SEC_FETCH_DEST'] ) : '';
		if ( '' !== $dest && ! in_array( $dest, array( 'document', 'iframe', 'frame' ), true ) ) {
			return true;
		}
		if ( isset( $_SERVER['HTTP_X_REQUESTED_WITH'] ) && 'xmlhttprequest' === strtolower( (string) $_SERVER['HTTP_X_REQUESTED_WITH'] ) ) {
			return true;
		}
		return (bool) preg_match( '/\.(webmanifest|json|js|mjs|css|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|mp4|webm|mp3)$/i', self::request_path() );
	}

	/** Path starts with one of the "Paths never scored" lines (v0.4.3). */
	public static function is_unscored_path( $path ) {
		$path = strtolower( (string) $path );
		foreach ( BlockerMD_Settings::lines( 'score_skip_paths' ) as $prefix ) {
			$prefix = strtolower( $prefix );
			if ( '/' !== $prefix[0] ) {
				$prefix = '/' . $prefix;
			}
			if ( 0 === strpos( $path, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Clear an IP's ban, login lockout and score (v0.4.3, Unban button).
	 * Returns false for an invalid IP.
	 */
	public static function unban( $ip ) {
		$ip = trim( (string) $ip );
		if ( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		foreach ( array( 'ban:', 'lock:', 'score:', 'lfail:', 'lpost:', 'wouldban:' ) as $prefix ) {
			BlockerMD_Store::delete( $prefix . $ip );
		}
		$user = wp_get_current_user();
		BlockerMD_Log::write( $ip, 'unban', 'unban', '(by ' . ( $user && $user->exists() ? $user->user_login : 'admin' ) . ')', '' );
		return true;
	}

	public static function request_path() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '/';
		$path = (string) parse_url( $uri, PHP_URL_PATH );
		$path = rawurldecode( $path );
		return '' === $path ? '/' : $path;
	}

	public static function is_probe( $path ) {
		static $regex = null;
		if ( null === $regex ) {
			$parts = array();
			foreach ( BlockerMD_Settings::lines( 'probe_paths' ) as $p ) {
				$p = trim( $p, '/' );
				if ( '' !== $p ) {
					$parts[] = preg_quote( $p, '#' );
				}
			}
			// Whole path segment: start of path or "/" before, end or "/", "." or "~" after.
			$regex = $parts ? '#(?:^|/)(?:' . implode( '|', $parts ) . ')(?:$|[/.~])#i' : '';
		}
		return '' !== $regex && (bool) preg_match( $regex, $path );
	}

	private static function is_login_endpoint( $path ) {
		$base = strtolower( basename( $path ) );
		return 'wp-login.php' === $base || 'xmlrpc.php' === $base;
	}

	private static function is_oembed( $path, $query ) {
		if ( false !== stripos( $path, '/wp-json/oembed/' ) ) {
			return true;
		}
		if ( '' === $query ) {
			return false;
		}
		parse_str( $query, $q );
		if ( isset( $q['rest_route'] ) && 0 === stripos( (string) $q['rest_route'], '/oembed/' ) ) {
			return true;
		}
		// Legacy-style "?url=...&format=xml|json" requests.
		return isset( $q['url'], $q['format'] ) && in_array( strtolower( (string) $q['format'] ), array( 'xml', 'json' ), true );
	}

	private static function is_user_enum( $path, $query ) {
		if ( preg_match( '#/wp-json/wp/v2/users(?:/|$)#i', $path ) ) {
			return true;
		}
		if ( '' === $query ) {
			return false;
		}
		parse_str( $query, $q );
		if ( isset( $q['rest_route'] ) && preg_match( '#^/wp/v2/users(?:/|$)#i', (string) $q['rest_route'] ) ) {
			return true;
		}
		// ?author=1 redirects to /author/<username>/. Only on the front end.
		return isset( $q['author'] ) && is_scalar( $q['author'] ) && preg_match( '/^\d+$/', trim( (string) $q['author'] ) )
			&& false === stripos( $path, '/wp-admin' );
	}

	private static function has_login_cookie() {
		foreach ( array_keys( $_COOKIE ) as $name ) {
			if ( 0 === strpos( (string) $name, 'wordpress_logged_in_' ) ) {
				return true;
			}
		}
		return false;
	}

	private static function is_odd_query( $path, $query ) {
		// One parameter, random hex-looking name, numeric value: "?1eaae7=84115".
		if ( ! preg_match( '/^[a-f0-9]{5,8}=\d{1,8}$/i', $query ) ) {
			return false;
		}
		// Only count it on URLs that are not normal content pages.
		$base = strtolower( basename( $path ) );
		return in_array( $base, array( 'admin-ajax.php', 'wp-load.php', 'wp-cron.php', 'index.php', 'xmlrpc.php' ), true )
			|| (bool) preg_match( '/\.(php|env|sql|bak|zip|key|ini|log)$/i', $path );
	}

	/** Returns the matching needle, or null. */
	private static function match_ua( $ua, array $needles ) {
		foreach ( $needles as $needle ) {
			if ( '' !== $needle && false !== stripos( $ua, $needle ) ) {
				return $needle;
			}
		}
		return null;
	}
}
