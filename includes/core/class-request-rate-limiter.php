<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Fixed-window request rate limiter for the unauthenticated OAuth endpoints.
 *
 * Distinct from {@see SPKWB_AIG_RateLimiter}, which counts *failed logins* and
 * applies a long lockout. This one counts *requests* in a fixed window
 * (e.g. 20 client registrations per minute per IP). Transient-backed, so it
 * rides the site's object cache.
 */
class SPKWB_AIG_Request_Rate_Limiter {

	/**
	 * Count one request against a bucket.
	 *
	 * @param string $bucket Caller-defined key (e.g. "oauth_token:1.2.3.4").
	 * @param int    $limit  Max requests allowed per window.
	 * @param int    $window Window length in seconds.
	 * @return int 0 when the request is allowed (and was counted); otherwise the
	 *             number of seconds until the window resets (>= 1).
	 */
	public static function hit( string $bucket, int $limit, int $window ): int {
		$window = max( 1, $window );
		$slot   = (int) floor( time() / $window );
		$key    = 'spkwb_aig_rl_' . md5( $bucket . '|' . $slot );

		$count = (int) get_transient( $key );
		if ( $count >= $limit ) {
			$reset = ( ( $slot + 1 ) * $window ) - time();
			return max( 1, $reset );
		}

		set_transient( $key, $count + 1, $window );
		return 0;
	}
}
