<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Public (no-auth) tool allowlist for the /mcp-public endpoint.
 *
 * AIG's LOCKED four-tier model keeps Tier 1 EMPTY in the shared Module Registry
 * ("anonymous gets nothing" — pinned by Test_SPKWB_AIG_Tier1_Manifest). The public MCP
 * surface does NOT relax that: instead it serves an EXPLICIT, hardcoded allowlist
 * of read-only, identity-free tools that already live in the registry (at Tier 2).
 * The allowlist — not the tool's tier — is the security boundary for the no-auth
 * endpoint, so the shared registry and the four-tier model stay untouched.
 *
 * Inclusion criteria — every entry MUST satisfy ALL THREE:
 *   1. required_capability === 'read' (never an admin / manage_options tool);
 *   2. the handler never dereferences the WP_User for identity, and the result
 *      contains no per-customer data (catalogue / pricing / checkout URL /
 *      version / license-validation only);
 *   3. the tool is fully self-contained — it does NOT delegate to another
 *      plugin's WP Ability whose permission_callback could behave differently
 *      for an anonymous (no-current-user) caller.
 *
 * The list is a hardcoded const ON PURPOSE — not a filter — so a personal-data or
 * admin tool can never be added at runtime. Adding a tool is a code change, pinned
 * by Test_SPKWB_AIG_Public_MCP_Server.
 *
 */
class SPKWB_AIG_Public_Toolset {

    /**
     * Canonical Module-Registry tool names served on the no-auth endpoint.
     * All names already match the MCP charset ^[a-zA-Z0-9_-]{1,64}$ (no "/"),
     * so no name normalization is required on the public surface.
     */
    const TOOLS = [
        // EDD — contributes only when EDD is configured (is_configured()).
        // NOTE: validate_license / fetch_latest_version are deliberately NOT here.
        // EDD's check_license/get_version API echoes customer_name + customer_email
        // and a paid-download URL, which must never be exposed on the no-auth
        // surface (security review). They stay Tier-2 on /mcp-server.
        'get_products',
        'get_checkout_url',
        // Site content — always contributes. The exact tool names
        // ChatGPT custom connectors require outside developer mode; identity-free
        // reads over publish-status, non-password public post types only
        // (criteria 1–3 verified in class-site-content-provider.php).
        'search',
        'fetch',
    ];

    /** @return string[] Allowlisted canonical tool names. */
    public static function names(): array {
        return self::TOOLS;
    }

    /** True if $name is on the public allowlist. */
    public static function is_public( string $name ): bool {
        return in_array( $name, self::TOOLS, true );
    }

    /**
     * The live public manifest: allowlist ∩ configured Module-Registry tools,
     * with a belt-and-suspenders read-only re-check. Only configured modules
     * contribute tools (get_all_tools()), so EDD must be set up for its
     * catalogue tools to appear; search/fetch are always present.
     *
     * @return array<string,array> canonical name => tool definition
     */
    public static function manifest(): array {
        if ( ! class_exists( 'SPKWB_AIG_Module_Registry' ) ) {
            return [];
        }
        $all = SPKWB_AIG_Module_Registry::instance()->get_all_tools();
        $out = [];
        foreach ( self::TOOLS as $name ) {
            if ( isset( $all[ $name ] )
                && ( $all[ $name ]['required_capability'] ?? 'read' ) === 'read' ) {
                $out[ $name ] = $all[ $name ];
            }
        }
        return $out;
    }
}
