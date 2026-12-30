<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Abstract base class for all AI-Gateway modules.
 *
 * Every module (EDD, Site Content, third-party) extends this class and implements
 * the abstract methods. Shared helpers (email resolution, sanitization,
 * HTTP wrappers) live here so they are available to all modules.
 */
abstract class SPKWB_AIG_Base_Provider {

    // ── Required — each module implements these ──────────────────────────────

    /** Unique slug for this module, e.g. 'edd' */
    abstract public function get_id(): string;

    /** Human-readable module name, e.g. 'Easy Digital Downloads' */
    abstract public function get_label(): string;

    /** Returns true if the module has credentials configured */
    abstract public function is_configured(): bool;

    /**
     * Returns tool definitions for the MCP manifest.
     * Each entry: [ 'name', 'tier', 'description', 'handler', 'required_capability', 'module' ]
     */
    abstract public function get_tools(): array;

    /** Renders credential fields in the admin Settings tab */
    abstract public function render_settings(): void;

    /** Saves credential options from the admin Settings form */
    abstract public function save_settings(): void;

    // ── Shared helpers ────────────────────────────────────────────────────────

    /**
     * User meta recording which administrator set a user's EDD email override.
     * Only the admin-only profile save path writes it.
     */
    const OVERRIDE_SET_BY_META = 'spkwb_aig_email_override_set_by';

    /**
     * Resolve the EDD email for a user: the spkwb_aig_edd_email override when an
     * administrator set it, otherwise the WP account email. The override decides
     * whose customer data a token user sees, so a value a user saved on their
     * own profile is never honoured.
     */
    protected function get_edd_email( int $user_id ): string {
        $override = sanitize_email( (string) get_user_meta( $user_id, 'spkwb_aig_edd_email', true ) );
        if ( '' !== $override && self::override_is_trusted( $user_id ) ) {
            return $override;
        }
        $user = get_userdata( $user_id );
        return $user ? $user->user_email : '';
    }

    /** Was this user's EDD email override set by an administrator? */
    public static function override_is_trusted( int $user_id ): bool {
        return (int) get_user_meta( $user_id, self::OVERRIDE_SET_BY_META, true ) > 0;
    }

    /**
     * Sanitize an array of AI-supplied parameters.
     * All values converted to sanitized strings. Numbers cast to absint.
     */
    protected function sanitize_params( array $params ): array {
        $clean = [];
        foreach ( $params as $key => $value ) {
            $key = sanitize_key( $key );
            if ( is_array( $value ) ) {
                $clean[ $key ] = $this->sanitize_params( $value );
            } elseif ( is_int( $value ) || is_float( $value ) ) {
                $clean[ $key ] = absint( $value );
            } else {
                $clean[ $key ] = sanitize_text_field( (string) $value );
            }
        }
        return $clean;
    }

    /**
     * Wrapper around wp_remote_get() with default timeout.
     * Returns decoded array or WP_Error.
     */
    protected function remote_get( string $url, array $args = [] ) {
        $args = array_merge( [ 'timeout' => 15 ], $args );
        $response = wp_remote_get( $url, $args );
        return $this->parse_response( $response );
    }

    /**
     * Wrapper around wp_remote_post() with default timeout.
     * Returns decoded array or WP_Error.
     */
    protected function remote_post( string $url, array $args = [] ) {
        $args = array_merge( [ 'timeout' => 15 ], $args );
        $response = wp_remote_post( $url, $args );
        return $this->parse_response( $response );
    }

    private function parse_response( $response ) {
        if ( is_wp_error( $response ) ) {
            return $response;
        }
        $code = wp_remote_retrieve_response_code( $response );
        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        if ( $code < 200 || $code >= 300 ) {
            // Common error shapes: 'message', 'errorMessage', or an 'errors' array.
            $msg = $data['message']
                ?? $data['errorMessage']
                ?? ( ! empty( $data['errors'] ) && is_array( $data['errors'] ) ? implode( ', ', array_map( 'strval', $data['errors'] ) ) : null )
                ?? "HTTP {$code}";
            return new WP_Error( 'remote_error', sanitize_text_field( $msg ), [ 'status' => $code ] );
        }
        return $data;
    }

    // ── Credential field UI helper ────────────────────────────────────────────

    /**
     * Render a masked credential input with "Change" link.
     *
     * @param string $option_name The wp_options key (stores encrypted value)
     * @param string $field_id    HTML id for the input
     * @param string $label       Field label
     */
    protected function render_credential_field( string $option_name, string $field_id, string $label ): void {
        $saved = get_option( $option_name, '' );
        $has_value = ! empty( $saved );
        ?>
        <tr>
            <th scope="row"><label for="<?php echo esc_attr( $field_id ); ?>"><?php echo esc_html( $label ); ?></label></th>
            <td>
                <?php if ( $has_value ) : ?>
                    <span class="aigateway-credential-mask">
                        <input type="text" value="&#x25CF;&#x25CF;&#x25CF;&#x25CF;&#x25CF;&#x25CF;&#x25CF;&#x25CF;"
                            readonly class="regular-text aigateway-credential-dots" aria-label="<?php esc_attr_e( 'Saved value (hidden)', 'speak2web-ai-gateway' ); ?>" />
                        <a href="#" class="aigateway-credential-change" data-target="<?php echo esc_attr( $field_id ); ?>">
                            <?php esc_html_e( 'Change', 'speak2web-ai-gateway' ); ?>
                        </a>
                    </span>
                    <input type="text" name="<?php echo esc_attr( $option_name ); ?>"
                        id="<?php echo esc_attr( $field_id ); ?>" class="regular-text aigateway-hidden"
                        autocomplete="off" />
                <?php else : ?>
                    <input type="text" name="<?php echo esc_attr( $option_name ); ?>"
                        id="<?php echo esc_attr( $field_id ); ?>" class="regular-text"
                        autocomplete="off" />
                <?php endif; ?>
            </td>
        </tr>
        <?php
    }

    /**
     * Sanitize callback for an encrypted credential option (register_setting).
     *
     * An empty submission keeps the stored value (the field is masked and only
     * sent when the admin clicked "Change"). A value that is already in the
     * stored ciphertext format is kept as-is, so a direct update_option() with
     * an encrypted value is never encrypted twice. Anything else is encrypted.
     *
     * @param string $option_name Option being saved.
     * @param mixed  $value       Submitted value.
     */
    public static function sanitize_credential( string $option_name, $value ): string {
        $value = is_scalar( $value ) ? trim( (string) $value ) : '';
        if ( '' === $value ) {
            return (string) get_option( $option_name, '' );
        }
        if ( SPKWB_AIG_Crypto::is_encrypted( $value ) ) {
            return $value;
        }
        $value = sanitize_text_field( $value );
        if ( '' === $value || str_repeat( '●', (int) ( strlen( $value ) / strlen( '●' ) ) ) === $value ) {
            return (string) get_option( $option_name, '' );
        }
        $encrypted = SPKWB_AIG_Crypto::encrypt( $value );
        return '' !== $encrypted ? $encrypted : (string) get_option( $option_name, '' );
    }

    /**
     * Get and decrypt a credential option.
     */
    protected function get_credential( string $option_name ): string {
        $stored = get_option( $option_name, '' );
        if ( empty( $stored ) ) return '';
        return SPKWB_AIG_Crypto::decrypt( $stored );
    }

    /**
     * True when a stored credential option is present AND actually decrypts to a non-empty
     * value. is_configured() implementations use this rather than a bare
     * `! empty( get_option( … ) )` so a tool is not advertised as configured when its
     * credential can no longer be read — e.g. after an AUTH_KEY rotation leaves the
     * ciphertext undecryptable.
     */
    protected function credential_is_readable( string $option_name ): bool {
        $stored = get_option( $option_name, '' );
        return ! empty( $stored ) && SPKWB_AIG_Crypto::can_decrypt( (string) $stored );
    }
}
