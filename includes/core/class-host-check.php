<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Host compatibility check for MCP connect.
 *
 * Some hosts block automated HTTP clients at the web-server layer, before
 * WordPress runs. SiteGround (2026 policy) connection-kills AI *training*
 * crawler UAs (anthropic-ai, GPTBot, ClaudeBot), allows agent/chat UAs
 * (Claude-User, ChatGPT-User, …), has intermittently 403'd plain HTTP-library
 * UAs (python-httpx — what claude.ai's OAuth phase presents as), serves
 * Anti-Bot AI JS challenges (HTTP 202 + sg-captcha header), and fleet-wide
 * intercepts root /.well-known/* in nginx. Any of these makes MCP connect die
 * with no visible error — the customer just never reaches their site's login
 * page.
 *
 * The check requests our own discovery endpoint twice — once with a
 * browser-like control user agent, once with the script-style user agent AI
 * connectors actually send — and compares outcomes. A control success paired
 * with a probe failure (including a challenge response) means the host is
 * filtering automated clients. A third, informational request tests whether
 * root /.well-known/* ever reaches WordPress.
 *
 * Caveat: the probe originates from the web server itself. It only sees the
 * host's edge stack when the site's public hostname routes loopback traffic
 * through it; a host that short-circuits loopback can hide the block
 * (verdict "ok" while external clients are still refused).
 */
class SPKWB_AIG_Host_Check {

	const TRANSIENT = 'spkwb_aig_host_check';
	const TTL       = 12 * HOUR_IN_SECONDS;

	/**
	 * The user agent claude.ai's connector infrastructure presents as during
	 * OAuth discovery / DCR / token exchange (authenticated MCP calls arrive
	 * as "Claude-User", which hosts allowlist). Version tracks what Anthropic
	 * currently ships.
	 */
	const PROBE_UA = 'python-httpx/0.28.1';

	/**
	 * Control — a genuine browser UA string. A "(compatible; ...)" bot-style
	 * token gets scored as automation by some WAFs, which would poison the
	 * comparison; the control must look like the traffic hosts always allow.
	 */
	const CONTROL_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

	/**
	 * Run the check (cached for TTL unless $force).
	 *
	 * @return array{status:string, control:array, probe:array, checked_at:int}
	 *         status: 'ok'          — both requests succeeded, no filtering seen
	 *                 'blocked'     — browser UA passes, script UA refused (UA filtering)
	 *                 'restricted'  — even the browser-style request was refused with an
	 *                                 HTTP error: discovery is not publicly readable at all
	 *                                 (REST-restricting security plugin, staging password,
	 *                                 host filtering) — MCP clients cannot connect
	 *                 'unknown'     — transport failure reaching ourselves; no conclusion
	 */
	public static function run( bool $force = false ): array {
		if ( ! $force ) {
			$cached = get_transient( self::TRANSIENT );
			if ( is_array( $cached ) && isset( $cached['status'] ) ) {
				return $cached;
			}
		}

		$url     = rest_url( 'speak2web-ai-gateway/v1/.well-known/oauth-protected-resource' );
		$control = self::fetch( $url, self::CONTROL_UA );
		$probe   = self::fetch( $url, self::PROBE_UA );

		if ( self::leg_ok( $control ) ) {
			$status = self::leg_ok( $probe ) ? 'ok' : 'blocked';
		} elseif ( 0 === $control['code'] && empty( $control['challenge'] ) ) {
			$status = 'unknown';
		} else {
			$status = 'restricted';
		}

		// Root /.well-known reachability (informational): some hosts' edge nginx
		// (SiteGround, fleet-wide) intercepts root /.well-known/* before WordPress,
		// which 404s RFC 8414/9728 root-form discovery. OAuth still works when the
		// client follows WWW-Authenticate resource_metadata / the path-appended
		// OIDC form under /wp-json — but it narrows client compatibility, so
		// surface it in the support message. Does not affect `status`.
		$root = self::fetch( home_url( '/.well-known/oauth-authorization-server' ), self::CONTROL_UA );

		$result = [
			'status'         => $status,
			'control'        => $control,
			'probe'          => $probe,
			'root_discovery' => [
				'code'      => $root['code'],
				'reachable' => self::leg_ok( $root ),
			],
			'checked_at'     => time(),
		];
		set_transient( self::TRANSIENT, $result, self::TTL );
		return $result;
	}

	/** A request leg succeeded: 2xx and not a hosting anti-bot challenge. */
	private static function leg_ok( array $leg ): bool {
		return $leg['code'] >= 200 && $leg['code'] < 300 && empty( $leg['challenge'] );
	}

	/**
	 * @return array{code:int, challenge:bool, error?:string} code 0 = transport
	 *         failure (incl. dropped connections); challenge = the host answered
	 *         with an anti-bot JS challenge instead of the real resource
	 *         (SiteGround's Anti-Bot AI: HTTP 202 + an "sg-captcha" header and a
	 *         redirect into /.well-known/sgcaptcha/ — a 2xx no automated client
	 *         can ever pass, so it must NOT count as success).
	 */
	private static function fetch( string $url, string $user_agent ): array {
		$response = wp_remote_get( $url, [
			'timeout'    => 5,
			'user-agent' => $user_agent,
			// Self-request: follow core's loopback convention (cron, Site Health).
			// We are testing UA filtering, not certificate trust — a local
			// self-signed cert must not turn the verdict into "unknown".
			'sslverify'  => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter.
		] );
		if ( is_wp_error( $response ) ) {
			return [ 'code' => 0, 'challenge' => false, 'error' => $response->get_error_message() ];
		}
		$code      = (int) wp_remote_retrieve_response_code( $response );
		$challenge = ( 202 === $code )
			|| '' !== (string) wp_remote_retrieve_header( $response, 'sg-captcha' )
			|| false !== strpos( (string) wp_remote_retrieve_body( $response ), '/.well-known/sgcaptcha/' );
		return [ 'code' => $code, 'challenge' => $challenge ];
	}

	/** Human-readable failure detail for one request leg ('' when it succeeded). */
	public static function describe_failure( array $leg ): string {
		if ( ! empty( $leg['error'] ) ) {
			return (string) $leg['error'];
		}
		if ( ! empty( $leg['challenge'] ) ) {
			return __( 'anti-bot JavaScript challenge (hosting captcha)', 'speak2web-ai-gateway' );
		}
		$code = (int) ( $leg['code'] ?? 0 );
		if ( $code >= 200 && $code < 300 ) {
			return '';
		}
		/* translators: %d: HTTP status code */
		return sprintf( __( 'HTTP %d', 'speak2web-ai-gateway' ), $code );
	}

	/**
	 * Plain-language, copy-paste request for the customer's hosting support chat.
	 * Reflects the 2026 hosting reality: agent user agents are usually allowed
	 * while OAuth-phase traffic (plain HTTP-library UAs), anti-bot IP scoring,
	 * and root /.well-known interception are what actually break MCP connects.
	 * On SiteGround the working channel is Help Desk → Other → "AI Crawlers
	 * Setup", and IP exemptions must go into the Anti-Bot AI itself.
	 */
	public static function support_message(): string {
		$msg = sprintf(
			/* translators: %s: the plugin's REST namespace URL */
			__( 'AI assistants (Claude, ChatGPT, Gemini) connect to our site over the Model Context Protocol at %s. Please make sure this URL path is fully exempt from bot filtering: (1) allow requests with plain HTTP-library user agents such as "python-httpx" — AI connectors use them during their sign-in (OAuth) phase; (2) whitelist the AI providers\' published egress ranges in the anti-bot system itself (not only the blocked-traffic list) — Anthropic publishes 160.79.104.0/21, OpenAI publishes theirs at openai.com/chatgpt-connectors.json; (3) do not serve JavaScript captcha challenges on this path — API clients cannot pass them. On SiteGround, please route this request via Help Desk → Other → "AI Crawlers Setup".', 'speak2web-ai-gateway' ),
			rest_url( 'speak2web-ai-gateway/v1/' )
		);

		$check = get_transient( self::TRANSIENT );
		if ( is_array( $check ) && isset( $check['root_discovery']['reachable'] ) && ! $check['root_discovery']['reachable'] ) {
			$msg .= ' ' . sprintf(
				/* translators: %s: the site's root .well-known URL */
				__( 'Additionally, requests to %s are answered by the web server before WordPress runs (404). If possible, please route /.well-known/oauth-authorization-server and /.well-known/oauth-protected-resource (including sub-paths) through to WordPress — some AI clients look up sign-in details there.', 'speak2web-ai-gateway' ),
				home_url( '/.well-known/…' )
			);
		}
		return $msg;
	}
}
