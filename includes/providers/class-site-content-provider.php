<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Site Content module — `search` + `fetch` over public published content.
 *
 * ChatGPT custom connectors outside developer mode ONLY accept servers exposing
 * the deep-research/company-knowledge tool contract, with these EXACT names:
 *
 *   search(query)  → { results: [ { id, title, url } ] }
 *   fetch(id)      → { id, title, text, url, metadata }
 *
 * Both are read-only, identity-free (the WP_User is never dereferenced) and
 * fully self-contained (WP core queries only), so they qualify for the
 * /mcp-public no-auth allowlist (SPKWB_AIG_Public_Toolset criteria 1–3). They are
 * registered at Tier 2 like every registry tool — Tier 1 stays empty in the
 * registry (LOCKED four-tier model); the public allowlist is what exposes them
 * anonymously.
 *
 * Scope guard: only posts that are publish-status, non-password-protected, and
 * of a public, searchable post type are ever returned — exactly what a
 * logged-out visitor sees on the site.
 */
class SPKWB_AIG_Site_Content_Provider extends SPKWB_AIG_Base_Provider {

    public function get_id(): string { return 'site_content'; }
    public function get_label(): string { return __( 'Site Content (search & fetch)', 'speak2web-ai-gateway' ); }

    /** Public WP content always exists — no credentials to configure. */
    public function is_configured(): bool { return true; }

    public function get_tools(): array {
        return [
            'search' => [
                'name'                => 'search',
                'tier'                => 2,
                'module'              => 'site_content',
                'description'         => __( 'Search this site\'s public content (posts, pages, products) by keyword. Returns a result list with id, title and url; pass an id to the fetch tool to read the full content. This is the standard search tool AI assistants use for site knowledge.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'search' ],
                'input_schema'        => [
                    'query' => [ 'type' => 'string', 'required' => true, 'description' => 'Keyword or phrase to search public site content for' ],
                ],
            ],
            'fetch'  => [
                'name'                => 'fetch',
                'tier'                => 2,
                'module'              => 'site_content',
                'description'         => __( 'Fetch the full text of one public content item by the id returned from search. Returns id, title, text, url and metadata.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'fetch' ],
                'input_schema'        => [
                    'id' => [ 'type' => 'string', 'required' => true, 'description' => 'Content id from a previous search result' ],
                ],
            ],
        ];
    }

    // ── Handlers (identity-free: $user is never read) ─────────────────────────

    /** @return array{results: array<int, array{id:string,title:string,url:string}>} */
    public function search( WP_User $user, array $params ): array {
        $query = trim( (string) ( $params['query'] ?? '' ) );
        if ( '' === $query ) {
            return [ 'results' => [] ];
        }

        $q = new WP_Query( [
            'post_type'           => self::searchable_post_types(),
            'post_status'         => 'publish',
            's'                   => $query,
            'posts_per_page'      => 10,
            'has_password'        => false,
            'no_found_rows'       => true,
            'ignore_sticky_posts' => true,
        ] );

        $results = [];
        foreach ( $q->posts as $post ) {
            $results[] = [
                'id'    => (string) $post->ID,
                'title' => html_entity_decode( get_the_title( $post ), ENT_QUOTES ),
                'url'   => (string) get_permalink( $post ),
            ];
        }
        return [ 'results' => $results ];
    }

    /** @return array|WP_Error {id,title,text,url,metadata} or not_found. */
    public function fetch( WP_User $user, array $params ) {
        $id   = absint( $params['id'] ?? 0 );
        $post = $id ? get_post( $id ) : null;

        if ( ! $post
            || 'publish' !== $post->post_status
            || '' !== $post->post_password
            || ! in_array( $post->post_type, self::searchable_post_types(), true ) ) {
            return new WP_Error( 'not_found', __( 'No public content with that id.', 'speak2web-ai-gateway' ) );
        }

        // Render through the_content as the CURRENT caller (anonymous on the
        // public server) so membership, paywall and age-gate plugins that
        // restrict content through that filter restrict it here too. Raw
        // post_content would hand an AI client the full text of gated posts.
        $prev_post       = $GLOBALS['post'] ?? null;
        $GLOBALS['post'] = $post;
        setup_postdata( $post );
        $html = (string) apply_filters( 'the_content', (string) $post->post_content ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- WordPress core filter.
        $GLOBALS['post'] = $prev_post;
        if ( $prev_post instanceof WP_Post ) {
            setup_postdata( $prev_post );
        } else {
            wp_reset_postdata();
        }
        $text = wp_strip_all_tags( strip_shortcodes( $html ), true );

        return [
            'id'       => (string) $post->ID,
            'title'    => html_entity_decode( get_the_title( $post ), ENT_QUOTES ),
            'text'     => $text,
            'url'      => (string) get_permalink( $post ),
            'metadata' => [
                'type'      => $post->post_type,
                'published' => get_post_time( 'c', true, $post ),
            ],
        ];
    }

    /** Public, searchable post types — what an anonymous visitor can browse. */
    private static function searchable_post_types(): array {
        $types = get_post_types( [ 'public' => true, 'exclude_from_search' => false ], 'names' );
        unset( $types['attachment'] );
        return array_values( $types );
    }

    // ── Not used — no credentials to configure ────────────────────────────────
    public function render_settings(): void {}
    public function save_settings(): void {}
}
