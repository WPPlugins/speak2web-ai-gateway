<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Transient-based IP rate limiter for the /auth endpoint.
 *
 * Options: spkwb_aig_rate_limit_attempts (default 5),
 *          spkwb_aig_rate_limit_window   (default 15 min),
 *          spkwb_aig_rate_limit_lockout  (default 30 min)
 *
 * Locked IPs stored in spkwb_aig_locked_ips option — FIFO, max 10 entries.
 */
class SPKWB_AIG_RateLimiter {

    // ── Is this IP currently locked out? ────────────────────────────────────
    // A lockout lives in its own transient whose lifetime is the configured
    // lockout duration, so it does not end when the attempt window does.
    public function check( string $ip ): bool {
        return false !== get_transient( $this->lock_key( $ip ) );
    }

    // ── Record a failed login attempt ────────────────────────────────────────
    public function record_failure( string $ip ): void {
        $key     = 'spkwb_aig_ratelimit_' . md5( $ip );
        $window  = max( 1, (int) get_option( 'spkwb_aig_rate_limit_window', 15 ) ) * 60;
        $current = (int) get_transient( $key );
        $current++;
        set_transient( $key, $current, $window );

        $max = max( 1, (int) get_option( 'spkwb_aig_rate_limit_attempts', 5 ) );
        if ( $current >= $max ) {
            $lockout    = max( 1, (int) get_option( 'spkwb_aig_rate_limit_lockout', 30 ) ) * 60;
            $unlocks_at = time() + $lockout;
            set_transient( $this->lock_key( $ip ), $unlocks_at, $lockout );
            delete_transient( $key ); // a fresh attempt window starts after the lockout
            $this->record_locked_ip( $ip, $unlocks_at );
        }
    }

    // ── Clear rate limit for an IP (on successful auth or admin unblock) ────
    public function clear( string $ip ): void {
        delete_transient( 'spkwb_aig_ratelimit_' . md5( $ip ) );
        delete_transient( $this->lock_key( $ip ) );
    }

    private function lock_key( string $ip ): string {
        return 'spkwb_aig_ratelimit_lock_' . md5( $ip );
    }

    // ── Username-scoped backstop ─────────────────────────────────
    // A per-IP limit alone is evadable by rotating the source IP (or a spoofed
    // X-Forwarded-For). A coarse per-username counter caps credential-stuffing
    // against a single account regardless of source. Its threshold/window are a
    // multiple of the IP limit so ordinary typos never lock a real account.
    const USER_MULTIPLIER = 3;

    private function user_key( string $username ): string {
        return 'spkwb_aig_ratelimit_u_' . md5( strtolower( $username ) );
    }

    public function check_user( string $username ): bool {
        if ( '' === $username ) return false;
        $attempts = (int) get_transient( $this->user_key( $username ) );
        $max      = (int) get_option( 'spkwb_aig_rate_limit_attempts', 5 ) * self::USER_MULTIPLIER;
        return $attempts >= $max;
    }

    public function record_user_failure( string $username ): void {
        if ( '' === $username ) return;
        $key     = $this->user_key( $username );
        $window  = (int) get_option( 'spkwb_aig_rate_limit_window', 15 ) * 60 * self::USER_MULTIPLIER;
        $current = (int) get_transient( $key ) + 1;
        set_transient( $key, $current, $window );
    }

    public function clear_user( string $username ): void {
        if ( '' === $username ) return;
        delete_transient( $this->user_key( $username ) );
    }

    // ── How many seconds remain in the lockout? ──────────────────────────────
    public function get_remaining_lockout( string $ip ): int {
        $unlocks_at = get_transient( $this->lock_key( $ip ) );
        if ( false !== $unlocks_at ) {
            return max( 0, (int) $unlocks_at - time() );
        }
        $locked_ips = $this->get_locked_ips();
        foreach ( $locked_ips as $entry ) {
            if ( isset( $entry['ip'] ) && $entry['ip'] === $ip ) {
                $remaining = (int) $entry['unlocks_at'] - time();
                return max( 0, $remaining );
            }
        }
        return 0;
    }

    // ── Store a locked IP in the admin-visible list ──────────────────────────
    public function record_locked_ip( string $ip, int $unlocks_at ): void {
        $entries = $this->get_locked_ips();
        // Remove existing entry for this IP
        $entries = array_filter( $entries, fn( $e ) => ( $e['ip'] ?? '' ) !== $ip );
        $entries = array_values( $entries );

        $entries[] = [
            'ip'         => $ip,
            'locked_at'  => time(),
            'unlocks_at' => $unlocks_at,
        ];

        // FIFO — keep last 10
        if ( count( $entries ) > 10 ) {
            $entries = array_slice( $entries, - 10 );
        }

        update_option( 'spkwb_aig_locked_ips', $entries );
    }

    // ── Unblock a specific IP ────────────────────────────────────────────────
    public function unblock( string $ip ): void {
        $this->clear( $ip );
        $entries = $this->get_locked_ips();
        $entries = array_values( array_filter( $entries, fn( $e ) => ( $e['ip'] ?? '' ) !== $ip ) );
        update_option( 'spkwb_aig_locked_ips', $entries );
    }

    // ── Get the stored list of locked IPs ────────────────────────────────────
    public function get_locked_ips(): array {
        $raw = get_option( 'spkwb_aig_locked_ips', [] );
        return is_array( $raw ) ? $raw : [];
    }
}
