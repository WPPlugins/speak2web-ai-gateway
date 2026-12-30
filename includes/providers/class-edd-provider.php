<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Easy Digital Downloads module.
 *
 * Tier 2 tools (own data): get_customer_details, validate_license, fetch_latest_version
 * No administrator tools: store-wide data and license management are never
 * exposed to remote clients (Tier 3 does not exist in this edition).
 */
class SPKWB_AIG_EDD_Provider extends SPKWB_AIG_Base_Provider {

    public function get_id(): string { return 'edd'; }
    public function get_label(): string { return 'Easy Digital Downloads'; }

    public function is_configured(): bool {
        // Both credentials must actually decrypt — a present-but-undecryptable value
        // (e.g. after an AUTH_KEY rotation) means the tools can't work.
        return $this->credential_is_readable( 'spkwb_aig_edd_api_key' )
            && $this->credential_is_readable( 'spkwb_aig_edd_api_token' );
    }

    // ── Tool definitions ─────────────────────────────────────────────────────
    public function get_tools(): array {
        return [
            'get_customer_details' => [
                'name'                => 'get_customer_details',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Retrieve EDD purchase history and lifetime value for the authenticated user\'s store account.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_customer_details' ],
                'input_schema'        => [],
                // No inputs — uses the authenticated user's email automatically
            ],
            'get_customer_orders' => [
                'name'                => 'get_customer_orders',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Retrieve the authenticated user\'s EDD purchase history — order IDs, products, amounts, and dates.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_customer_orders' ],
                'input_schema'        => [],
                // No inputs — email derived from authenticated WP user, not AI-supplied
            ],
            'get_customer_licenses' => [
                'name'                => 'get_customer_licenses',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Retrieve all EDD license keys belonging to the authenticated user, including status, expiry, and activation count.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_customer_licenses' ],
                'input_schema'        => [],
                // No inputs — email derived from authenticated WP user, not AI-supplied
            ],
            'get_cart_contents' => [
                'name'                => 'get_cart_contents',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Use when the customer asks what is in their cart or about their current cart total. Returns the items in the visitor\'s EDD shopping cart with quantities and totals.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_cart_contents' ],
                'input_schema'        => [],
                // Reads the visitor's session cart — no inputs.
            ],
            'get_subscription_status' => [
                'name'                => 'get_subscription_status',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Use when the customer asks about their subscription, renewal date, or next charge. Returns the authenticated user\'s EDD Recurring subscriptions with status, renewal date, and amount.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_subscription_status' ],
                'input_schema'        => [],
                // No inputs — subscriptions derived from the authenticated WP user.
            ],
            'get_products' => [
                'name'                => 'get_products',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Use when the customer asks what products are available, wants to browse the store, or asks about pricing. Returns the active product catalog with IDs, names, prices, and descriptions.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_products' ],
                'input_schema'        => [],
            ],
            'get_checkout_url' => [
                'name'                => 'get_checkout_url',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Use when the customer wants to buy a product or add it to their cart. Returns a direct checkout URL. Pass this URL back in the navigate_to field so the customer is taken straight to checkout.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'get_checkout_url' ],
                'input_schema'        => [
                    'download_id' => [ 'type' => 'integer', 'required' => true,  'description' => 'EDD product ID — get this from get_products first' ],
                    'price_id'    => [ 'type' => 'integer', 'required' => false, 'description' => 'Price variation ID for variable-priced products (optional)' ],
                ],
            ],
            'validate_license' => [
                'name'                => 'validate_license',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Check the status of an EDD license key. Requires: license_key, site_url.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'validate_license' ],
                'input_schema'        => [
                    'license_key' => [ 'type' => 'string', 'required' => true,  'description' => 'EDD license key to validate' ],
                    'site_url'    => [ 'type' => 'string', 'required' => false, 'description' => 'Site URL the license is activated on (defaults to current site)' ],
                ],
            ],
            'fetch_latest_version' => [
                'name'                => 'fetch_latest_version',
                'tier'                => 2,
                'module'              => 'edd',
                'description'         => __( 'Check if an EDD-licensed product is up to date. Requires: license_key.', 'speak2web-ai-gateway' ),
                'required_capability' => 'read',
                'handler'             => [ $this, 'fetch_latest_version' ],
                'input_schema'        => [
                    'license_key' => [ 'type' => 'string', 'required' => true, 'description' => 'EDD license key to check version for' ],
                ],
            ],
        ];
    }

    /**
     * The EDD store to query: the URL configured on the EDD tab, or this site.
     */
    public function store_url(): string {
        $url = esc_url_raw( (string) get_option( 'spkwb_aig_edd_store_url', '' ) );
        return '' !== $url ? $url : get_home_url();
    }

    // ── Tier 2: get_customer_details ─────────────────────────────────────────
    public function get_customer_details( WP_User $user, array $params ): array {
        $email   = $this->get_edd_email( $user->ID );
        $store   = $this->store_url();
        $api_key = $this->get_credential( 'spkwb_aig_edd_api_key' );
        $api_tok = $this->get_credential( 'spkwb_aig_edd_api_token' );

        // Resolve canonical email from EDD (handles case mismatches between
        // WordPress user email and EDD stored email, e.g. Jane@ vs jane@).
        // Prefer numeric EDD customer ID for the API `customer` param — avoids
        // query-string issues with `@` in emails when pasted in browsers/proxies.
        $customer_param = $email;
        if ( function_exists( 'edd_get_customer_by' ) ) {
            $edd_customer = edd_get_customer_by( 'email', $email );
            if ( $edd_customer && ! empty( $edd_customer->email ) ) {
                $email = $edd_customer->email;
            }
            if ( $edd_customer && ! empty( $edd_customer->id ) ) {
                $customer_param = (string) (int) $edd_customer->id;
            }
        }

        // EDD REST API expects `customer` (EDD customer ID, WP user ID, or email), not `email`.
        // v2 endpoint returns `customers` + `request_speed`; see
        // https://easydigitaldownloads.com/docs/edd-rest-api-v2-customers/
        $url = add_query_arg( [
            'key'      => $api_key,
            'token'    => $api_tok,
            'customer' => $customer_param,
        ], trailingslashit( $store ) . 'edd-api/v2/customers' );

        $data = $this->remote_get( $url );
        if ( is_wp_error( $data ) ) return [ 'error' => $data->get_error_message() ];

        $customers = $data['customers'] ?? [];
        $filtered  = array_filter( $customers, function( $c ) use ( $email ) {
            return isset( $c['info']['email'] )
                && strtolower( $c['info']['email'] ) === strtolower( $email );
        });

        return [
            'email'    => $email,
            'customer' => array_values( $filtered )[0] ?? null,
        ];
    }

    // ── Tier 2: get_customer_orders ──────────────────────────────────────────
    public function get_customer_orders( WP_User $user, array $params ): array {
        $email = $this->get_edd_email( $user->ID );

        if ( empty( $email ) ) {
            return [ 'error' => __( 'No EDD email found for this user.', 'speak2web-ai-gateway' ) ];
        }

        if ( ! function_exists( 'edd_get_orders' ) ) {
            return [ 'error' => __( 'Easy Digital Downloads is not active on this site.', 'speak2web-ai-gateway' ) ];
        }

        // Resolve canonical EDD email (handles case mismatches)
        if ( function_exists( 'edd_get_customer_by' ) ) {
            $edd_customer = edd_get_customer_by( 'email', $email );
            if ( $edd_customer && ! empty( $edd_customer->email ) ) {
                $email = $edd_customer->email;
            }
        }

        // Query orders directly via EDD PHP API — bypasses broken REST API
        $orders = edd_get_orders( [
            'email'   => $email,
            'status'  => [ 'complete', 'publish' ],
            'number'  => 50,
            'orderby' => 'date_created',
            'order'   => 'DESC',
        ] );

        if ( empty( $orders ) ) {
            return [
                'email'   => $email,
                'orders'  => [],
                'total'   => 0,
                'message' => 'No completed orders found for this customer.',
            ];
        }

        $result = [];
        foreach ( $orders as $order ) {
            $items = [];
            if ( function_exists( 'edd_get_order_items' ) ) {
                $order_items = edd_get_order_items( [ 'order_id' => $order->id ] );
                foreach ( $order_items as $item ) {
                    $items[] = [
                        'product_id'   => $item->product_id ?? null,
                        'product_name' => $item->product_name ?? null,
                        'price'        => $item->total ?? null,
                        'price_name'   => $item->price_name ?? null,
                    ];
                }
            }

            $result[] = [
                'id'       => $order->id,
                'date'     => $order->date_created,
                'total'    => $order->total,
                'status'   => $order->status,
                'gateway'  => $order->gateway,
                'products' => $items,
            ];
        }

        return [
            'email'  => $email,
            'orders' => $result,
            'total'  => count( $result ),
        ];
    }

    // ── Tier 2: get_customer_licenses ────────────────────────────────────────
    public function get_customer_licenses( WP_User $user, array $params ): array {
        $email = $this->get_edd_email( $user->ID );

        if ( empty( $email ) ) {
            return [ 'error' => __( 'No EDD email found for this user.', 'speak2web-ai-gateway' ) ];
        }

        if ( ! function_exists( 'edd_software_licensing' ) ) {
            return [ 'error' => __( 'EDD Software Licensing is not active on this site.', 'speak2web-ai-gateway' ) ];
        }

        // Resolve canonical EDD email (handles case mismatches)
        $customer = null;
        if ( function_exists( 'edd_get_customer_by' ) ) {
            $edd_customer = edd_get_customer_by( 'email', $email );
            if ( $edd_customer && ! empty( $edd_customer->email ) ) {
                $email    = $edd_customer->email;
                $customer = $edd_customer;
            }
        }

        // EDD Software Licensing 3.6+ stores licenses in wp_edd_licenses with BOTH
        // customer_id and user_id. SL's get_licenses() often defaults to status=active
        // only, so inactive/expired/disabled keys disappear — use explicit statuses and
        // merge a direct table read as a reliable fallback.
        $licenses_db = edd_software_licensing()->licenses_db;
        $by_id       = [];
        $cid         = ( $customer && ! empty( $customer->id ) ) ? (int) $customer->id : 0;
        $uid         = (int) $user->ID;

        if ( $customer && $cid > 0 ) {
            $rows = $licenses_db->get_licenses( [
                'number'      => 100,
                'customer_id' => $cid,
                'orderby'     => 'id',
                'order'       => 'DESC',
            ] );
            foreach ( (array) $rows as $row ) {
                if ( ! empty( $row->id ) ) {
                    $by_id[ (int) $row->id ] = $row;
                }
            }
        }

        if ( $uid > 0 ) {
            $rows_user = $licenses_db->get_licenses( [
                'number'  => 100,
                'user_id' => $uid,
                'orderby' => 'id',
                'order'   => 'DESC',
            ] );
            foreach ( (array) $rows_user as $row ) {
                if ( ! empty( $row->id ) ) {
                    $by_id[ (int) $row->id ] = $row;
                }
            }
        }

        $this->merge_edd_licenses_from_table( $by_id, $cid, $uid, $licenses_db );

        $licenses = array_values( $by_id );

        if ( empty( $licenses ) ) {
            return [
                'email'    => $email,
                'licenses' => [],
                'message'  => $customer
                    ? 'No licenses found for this customer (checked by EDD customer ID and WordPress user ID).'
                    : 'No EDD customer record for this email, and no licenses linked to this WordPress user.',
            ];
        }

        $result = [];
        foreach ( $licenses as $license ) {
            // DB rows use license_key; EDD_SL_License objects use "key" per EDD docs.
            $license_key = isset( $license->license_key ) ? $license->license_key : ( $license->key ?? '' );
            $expires_raw = isset( $license->expiration ) ? $license->expiration : ( $license->expires ?? null );
            $expires_out = 'lifetime';
            if ( ! empty( $expires_raw ) ) {
                $expires_out = is_numeric( $expires_raw )
                    ? gmdate( 'Y-m-d', (int) $expires_raw )
                    : $expires_raw;
            }

            $result[] = [
                'key'                => $license_key,
                'product'            => get_the_title( $license->download_id ),
                'status'             => $license->status,
                'expires'            => $expires_out,
                'activation_limit'   => $license->activation_limit,
                'activation_count'   => $license->activation_count,
                'download_id'        => $license->download_id,
            ];
        }

        return [
            'email'    => $email,
            'licenses' => $result,
            'total'    => count( $result ),
        ];
    }

    // ── Tier 2: get_cart_contents ────────────────────────────────────────────
    // Reads the visitor's EDD session cart. Session-based (not user-bound), so it
    // reflects whatever the current request's EDD session holds; the tier-2 gate
    // keeps it to identified callers. (Anonymous cart-read would need a tier-1
    // variant + cross-origin session handling — deferred.)
    public function get_cart_contents( WP_User $user, array $params ): array {
        if ( ! function_exists( 'edd_get_cart_contents' ) ) {
            return [ 'error' => __( 'Easy Digital Downloads is not active on this site.', 'speak2web-ai-gateway' ) ];
        }

        $contents = edd_get_cart_contents();
        if ( empty( $contents ) ) {
            return [
                'items'   => [],
                'count'   => 0,
                'total'   => 0,
                'message' => __( 'The cart is empty.', 'speak2web-ai-gateway' ),
            ];
        }

        $items = [];
        foreach ( (array) $contents as $entry ) {
            $download_id = isset( $entry['id'] ) ? (int) $entry['id'] : 0;
            $options     = isset( $entry['options'] ) && is_array( $entry['options'] ) ? $entry['options'] : [];
            $items[]     = [
                'download_id' => $download_id,
                'product'     => $download_id ? get_the_title( $download_id ) : null,
                'price_id'    => isset( $options['price_id'] ) ? (int) $options['price_id'] : null,
                'quantity'    => isset( $entry['quantity'] ) ? (int) $entry['quantity'] : 1,
                'price'       => function_exists( 'edd_get_cart_item_price' ) ? edd_get_cart_item_price( $download_id, $options ) : null,
            ];
        }

        return [
            'items'    => $items,
            'count'    => function_exists( 'edd_get_cart_quantity' ) ? (int) edd_get_cart_quantity() : count( $items ),
            'subtotal' => function_exists( 'edd_get_cart_subtotal' ) ? edd_get_cart_subtotal() : null,
            'total'    => function_exists( 'edd_get_cart_total' ) ? edd_get_cart_total() : null,
            'currency' => function_exists( 'edd_get_currency' ) ? edd_get_currency() : null,
        ];
    }

    // ── Tier 2: get_subscription_status (EDD Recurring) ─────────────────────
    public function get_subscription_status( WP_User $user, array $params ): array {
        $email = $this->get_edd_email( $user->ID );
        if ( empty( $email ) ) {
            return [ 'error' => __( 'No EDD email found for this user.', 'speak2web-ai-gateway' ) ];
        }
        if ( ! class_exists( 'EDD_Subscriptions_DB' ) ) {
            return [ 'error' => __( 'EDD Recurring Payments is not active on this site.', 'speak2web-ai-gateway' ) ];
        }

        $customer = function_exists( 'edd_get_customer_by' ) ? edd_get_customer_by( 'email', $email ) : null;
        if ( ! $customer || empty( $customer->id ) ) {
            return [
                'email'         => $email,
                'subscriptions' => [],
                'message'       => __( 'No EDD customer record for this email.', 'speak2web-ai-gateway' ),
            ];
        }

        $db   = new EDD_Subscriptions_DB();
        $subs = $db->get_subscriptions( [
            'customer_id' => (int) $customer->id,
            'number'      => 50,
            'orderby'     => 'id',
            'order'       => 'DESC',
        ] );

        if ( empty( $subs ) ) {
            return [
                'email'         => $email,
                'subscriptions' => [],
                'message'       => __( 'No subscriptions found for this customer.', 'speak2web-ai-gateway' ),
            ];
        }

        $result = [];
        foreach ( (array) $subs as $sub ) {
            $result[] = [
                'id'           => isset( $sub->id ) ? (int) $sub->id : null,
                'product'      => ! empty( $sub->product_id ) ? get_the_title( $sub->product_id ) : null,
                'status'       => $sub->status ?? null,
                'renewal_date' => $sub->expiration ?? null,
                'amount'       => $sub->recurring_amount ?? null,
                'period'       => $sub->period ?? null,
                'times_billed' => isset( $sub->bill_times ) ? (int) $sub->bill_times : null,
            ];
        }

        return [
            'email'         => $email,
            'subscriptions' => $result,
            'total'         => count( $result ),
        ];
    }

    // ── Tier 2: get_products ─────────────────────────────────────────────────
    public function get_products( WP_User $user, array $params ): array {
        $store = $this->store_url();

        // Products endpoint is public — no key/token needed
        $url = add_query_arg( [
            'number' => 100,
        ], trailingslashit( $store ) . 'edd-api/products' );

        $data = $this->remote_get( $url );
        if ( is_wp_error( $data ) ) return [ 'error' => $data->get_error_message() ];

        $products = $data['products'] ?? [];

        // Filter to published products only
        $active = array_values( array_filter( $products, function( $p ) {
            return ( $p['info']['status'] ?? '' ) === 'publish';
        } ) );

        return [
            'products' => array_map( function( $p ) {
                $info    = $p['info'] ?? [];
                $pricing = $p['pricing'] ?? [];

                // Handle variable pricing (multiple price options)
                $prices = [];
                foreach ( $pricing as $key => $value ) {
                    if ( is_numeric( $key ) ) {
                        $prices[] = [ 'price_id' => (int) $key, 'amount' => $value ];
                    } elseif ( $key === 'amount' ) {
                        $prices[] = [ 'price_id' => null, 'amount' => $value ];
                    }
                }

                return [
                    'id'          => $info['id'] ?? null,
                    'name'        => $info['title'] ?? null,
                    'description' => wp_strip_all_tags( $info['excerpt'] ?? $info['content'] ?? '' ),
                    'permalink'   => $info['permalink'] ?? null,
                    'prices'      => $prices,
                ];
            }, $active ),
            'total' => count( $active ),
        ];
    }

    // ── Tier 2: get_checkout_url ─────────────────────────────────────────────
    public function get_checkout_url( WP_User $user, array $params ): array {
        $download_id = absint( $params['download_id'] ?? 0 );
        $price_id    = isset( $params['price_id'] ) ? absint( $params['price_id'] ) : null;
        $store       = $this->store_url();

        if ( empty( $download_id ) ) {
            return [ 'error' => __( 'download_id is required.', 'speak2web-ai-gateway' ) ];
        }

        $args = [
            'edd_action'  => 'add_to_cart',
            'download_id' => $download_id,
        ];

        if ( ! is_null( $price_id ) ) {
            $args['edd_options[price_id]'] = $price_id;
        }

        $checkout_url = add_query_arg( $args, trailingslashit( $store ) );

        return [
            'download_id'  => $download_id,
            'checkout_url' => $checkout_url,
            'message'      => 'Return this URL in navigate_to to send the customer directly to checkout.',
        ];
    }

    /**
     * True when $license belongs to the calling user, or the caller is an administrator.
     * Keeps the tier-2 license tools from probing arbitrary keys: a logged-in customer may
     * only validate / version-check a license registered to their own account, while a
     * tier-3 admin may act on any key. Fails closed — if ownership can't be determined (EDD
     * Software Licensing not present locally), a non-admin caller is refused.
     */
    private function caller_owns_license_key( WP_User $user, string $license ): bool {
        if ( user_can( $user, 'manage_options' ) ) {
            return true; // tier-3: cross-customer support
        }
        $license = strtolower( trim( $license ) );
        if ( '' === $license ) {
            return false;
        }
        return in_array( $license, $this->get_caller_license_keys( $user ), true );
    }

    /**
     * The set of license keys registered to the calling user (lowercased). Mirrors the lookup
     * in get_customer_licenses() — by EDD customer_id and WordPress user_id. Empty when EDD
     * Software Licensing is unavailable locally or the user has no licenses.
     *
     * @return string[]
     */
    private function get_caller_license_keys( WP_User $user ): array {
        if ( ! function_exists( 'edd_software_licensing' ) ) {
            return [];
        }
        $sl = edd_software_licensing();
        if ( ! $sl || empty( $sl->licenses_db ) ) {
            return [];
        }
        $licenses_db = $sl->licenses_db;

        $cid = 0;
        if ( function_exists( 'edd_get_customer_by' ) ) {
            $email = $this->get_edd_email( $user->ID );
            if ( '' !== $email ) {
                $edd_customer = edd_get_customer_by( 'email', $email );
                if ( $edd_customer && ! empty( $edd_customer->id ) ) {
                    $cid = (int) $edd_customer->id;
                }
            }
        }

        $rows = [];
        if ( $cid > 0 ) {
            $rows = array_merge( $rows, (array) $licenses_db->get_licenses( [ 'number' => 100, 'customer_id' => $cid ] ) );
        }
        if ( (int) $user->ID > 0 ) {
            $rows = array_merge( $rows, (array) $licenses_db->get_licenses( [ 'number' => 100, 'user_id' => (int) $user->ID ] ) );
        }

        $keys = [];
        foreach ( $rows as $row ) {
            $key = is_object( $row ) ? ( $row->license_key ?? $row->key ?? '' ) : '';
            if ( '' !== $key ) {
                $keys[] = strtolower( trim( (string) $key ) );
            }
        }
        return array_values( array_unique( $keys ) );
    }

    // ── Tier 2: validate_license ─────────────────────────────────────────────
    public function validate_license( WP_User $user, array $params ): array {
        $license  = sanitize_text_field( $params['license_key'] ?? '' );
        $site_url = esc_url_raw( $params['site_url'] ?? get_home_url() );
        $store    = $this->store_url();

        if ( empty( $license ) ) {
            return [ 'error' => __( 'license_key is required.', 'speak2web-ai-gateway' ) ];
        }
        if ( ! $this->caller_owns_license_key( $user, $license ) ) {
            return [ 'error' => __( 'You can only look up a license key registered to your account.', 'speak2web-ai-gateway' ) ];
        }

        $url = add_query_arg( [
            'edd_action' => 'check_license',
            'license'    => $license,
            'url'        => rawurlencode( $site_url ),
        ], trailingslashit( $store ) );

        $data = $this->remote_get( $url );
        if ( is_wp_error( $data ) ) return [ 'error' => $data->get_error_message() ];

        return $data;
    }

    // ── Tier 2: fetch_latest_version ─────────────────────────────────────────
    public function fetch_latest_version( WP_User $user, array $params ): array {
        $license = sanitize_text_field( $params['license_key'] ?? '' );
        $store   = $this->store_url();

        if ( empty( $license ) ) {
            return [ 'error' => __( 'license_key is required.', 'speak2web-ai-gateway' ) ];
        }
        if ( ! $this->caller_owns_license_key( $user, $license ) ) {
            return [ 'error' => __( 'You can only look up a license key registered to your account.', 'speak2web-ai-gateway' ) ];
        }

        $url = add_query_arg( [
            'edd_action' => 'get_version',
            'license'    => $license,
        ], trailingslashit( $store ) );

        $data = $this->remote_get( $url );
        if ( is_wp_error( $data ) ) return [ 'error' => $data->get_error_message() ];

        return $data;
    }

    // ── Store stats: used only by the wp-admin "Test connection" button ─────────
    // Not a tool: never reachable from MCP, REST or the Abilities API.
    public function get_store_stats( WP_User $user, array $params ): array {
        $store   = $this->store_url();
        $api_key = $this->get_credential( 'spkwb_aig_edd_api_key' );
        $api_tok = $this->get_credential( 'spkwb_aig_edd_api_token' );

        $url = add_query_arg( [
            'key'   => $api_key,
            'token' => $api_tok,
        ], trailingslashit( $store ) . 'edd-api/stats' );

        $data = $this->remote_get( $url );
        if ( is_wp_error( $data ) ) return [ 'error' => $data->get_error_message() ];

        return $data;
    }

    /**
     * Merge rows from wp_edd_licenses directly. SL's get_licenses() can omit keys that
     * are inactive/expired/disabled depending on version/defaults; the admin list shows all statuses.
     *
     * @param array<int,object> $by_id      License rows keyed by license id (updated by reference).
     * @param int               $customer_id EDD customer id or 0.
     * @param int               $user_id  WordPress user id.
     * @param object            $licenses_db EDD_SL_Licenses_DB instance.
     */
    private function merge_edd_licenses_from_table( array &$by_id, int $customer_id, int $user_id, $licenses_db ): void {
        global $wpdb;

        $table = ( is_object( $licenses_db ) && ! empty( $licenses_db->table_name ) )
            ? $licenses_db->table_name
            : $wpdb->prefix . 'edd_licenses';

        // Table name comes from EDD (or $wpdb->prefix); allow only a plain identifier.
        if ( ! is_string( $table ) || ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) ) {
            return;
        }
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Existence check for EDD Software Licensing's own table; no API exists.
        if ( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) ) !== $table ) {
            return;
        }

        // EDD Software Licensing's own table: identifier validated above, values bound with prepare(); read-only, per-request MCP lookup.
        // phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter
        $rows = [];
        if ( $customer_id > 0 && $user_id > 0 ) {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT * FROM `{$table}` WHERE `customer_id` = %d OR `user_id` = %d ORDER BY `id` DESC LIMIT 100",
                    $customer_id,
                    $user_id
                )
            );
        } elseif ( $customer_id > 0 ) {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT * FROM `{$table}` WHERE `customer_id` = %d ORDER BY `id` DESC LIMIT 100",
                    $customer_id
                )
            );
        } elseif ( $user_id > 0 ) {
            $rows = $wpdb->get_results(
                $wpdb->prepare(
                    "SELECT * FROM `{$table}` WHERE `user_id` = %d ORDER BY `id` DESC LIMIT 100",
                    $user_id
                )
            );
        }
        // phpcs:enable

        foreach ( (array) $rows as $row ) {
            if ( ! empty( $row->id ) ) {
                $by_id[ (int) $row->id ] = $row;
            }
        }
    }

    // ── WordPress Abilities API ───────────────────────────────────────────────

    /**
     * Ability ids this module registers (when configured), keyed by the
     * Module Registry tool they wrap. Tier 3 (admin) tools are never registered
     * as abilities.
     */
    const ABILITIES = [
        'get_customer_details'    => 'speak2web-ai-gateway/get-customer-details',
        'get_cart_contents'       => 'speak2web-ai-gateway/get-cart-contents',
        'get_subscription_status' => 'speak2web-ai-gateway/get-subscription-status',
        'validate_license'        => 'speak2web-ai-gateway/validate-license',
        'fetch_latest_version'    => 'speak2web-ai-gateway/fetch-latest-version',
        'get_customer_orders'     => 'speak2web-ai-gateway/get-customer-orders',
        'get_customer_licenses'   => 'speak2web-ai-gateway/get-customer-licenses',
        'get_products'            => 'speak2web-ai-gateway/get-products',
        'get_checkout_url'        => 'speak2web-ai-gateway/get-checkout-url',
    ];

    /**
     * Register the Tier 2 EDD tools as WordPress Abilities (WP 6.9+). Called on
     * wp_abilities_api_init. Identity is always the current WordPress user;
     * data isolation is enforced inside each handler.
     *
     * @param callable|string $permission_cb Ability permission callback.
     */
    public function register_abilities( $permission_cb ): void {
        if ( ! function_exists( 'wp_register_ability' ) || ! $this->is_configured() ) {
            return;
        }

        $empty_schema = [
            'type'       => 'object',
            'properties' => new stdClass(),
            'required'   => [],
        ];

        $defs = [
            'get_customer_details' => [
                'label'        => __( 'Get Customer Details', 'speak2web-ai-gateway' ),
                'description'  => __( 'Retrieve EDD purchase history and lifetime value for the current user\'s store account.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'get_cart_contents' => [
                'label'        => __( 'Get Cart Contents', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer asks what is in their cart or about their current cart total. Returns the items in the visitor\'s EDD shopping cart with quantities and totals.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'get_subscription_status' => [
                'label'        => __( 'Get Subscription Status', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer asks about their subscription, renewal date, or next charge. Returns the current user\'s EDD Recurring subscriptions with status, renewal date, and amount.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'validate_license' => [
                'label'        => __( 'Validate License', 'speak2web-ai-gateway' ),
                'description'  => __( 'Check the status of an EDD Software Licensing key registered to the current user. Requires: license_key, site_url.', 'speak2web-ai-gateway' ),
                'input_schema' => [
                    'type'       => 'object',
                    'properties' => [
                        'license_key' => [ 'type' => 'string', 'description' => 'The EDD license key to check' ],
                        'site_url'    => [ 'type' => 'string', 'description' => 'The site URL the license is activated on' ],
                    ],
                    'required'   => [ 'license_key', 'site_url' ],
                ],
            ],
            'fetch_latest_version' => [
                'label'        => __( 'Fetch Latest Version', 'speak2web-ai-gateway' ),
                'description'  => __( 'Check if an EDD-licensed product owned by the current user is up to date. Requires: license_key.', 'speak2web-ai-gateway' ),
                'input_schema' => [
                    'type'       => 'object',
                    'properties' => [
                        'license_key' => [ 'type' => 'string', 'description' => 'The EDD license key to check' ],
                    ],
                    'required'   => [ 'license_key' ],
                ],
            ],
            'get_customer_orders' => [
                'label'        => __( 'Get Customer Orders', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer asks about their past purchases, order history, what they have bought, how much they have spent, or when they purchased a product.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'get_customer_licenses' => [
                'label'        => __( 'Get Customer Licenses', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer asks about their license keys, what licenses they own, whether a license is active or expired, or how many sites they can activate on.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'get_products' => [
                'label'        => __( 'Get Products', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer asks what products are available, wants to browse the store, or asks about pricing. Returns the active product catalog with IDs, names, prices, and descriptions.', 'speak2web-ai-gateway' ),
                'input_schema' => $empty_schema,
            ],
            'get_checkout_url' => [
                'label'        => __( 'Get Checkout URL', 'speak2web-ai-gateway' ),
                'description'  => __( 'Use when the customer wants to buy a product or add it to their cart. Returns a direct checkout URL.', 'speak2web-ai-gateway' ),
                'input_schema' => [
                    'type'       => 'object',
                    'properties' => [
                        'download_id' => [ 'type' => 'integer', 'description' => 'EDD product ID — get this from get-products first' ],
                        'price_id'    => [ 'type' => 'integer', 'description' => 'Price variation ID for variable-priced products (optional)' ],
                    ],
                    'required'   => [ 'download_id' ],
                ],
            ],
        ];

        foreach ( $defs as $method => $def ) {
            wp_register_ability( self::ABILITIES[ $method ], [
                'label'               => $def['label'],
                'description'         => $def['description'],
                'category'            => 'speak2web-ai-gateway',
                'input_schema'        => $def['input_schema'],
                'meta'                => [ 'annotations' => [ 'readonly' => true, 'destructive' => false ] ],
                'execute_callback'    => function ( $input = [] ) use ( $method ): array {
                    return $this->{$method}( wp_get_current_user(), is_array( $input ) ? $input : [] );
                },
                'permission_callback' => $permission_cb,
            ] );
        }
    }


    // ── Admin settings rendering ──────────────────────────────────────────────
    public function render_settings(): void {
        $store_url = $this->store_url();
        ?>
        <table class="form-table">
            <?php
            $this->render_credential_field( 'spkwb_aig_edd_api_key',   'spkwb_aig_edd_api_key',   __( 'EDD API Key', 'speak2web-ai-gateway' ) );
            $this->render_credential_field( 'spkwb_aig_edd_api_token', 'spkwb_aig_edd_api_token', __( 'EDD API Token', 'speak2web-ai-gateway' ) );
            ?>
            <tr>
                <th scope="row"><label for="spkwb_aig_edd_store_url"><?php esc_html_e( 'EDD Store URL', 'speak2web-ai-gateway' ); ?></label></th>
                <td>
                    <input type="url" name="spkwb_aig_edd_store_url" id="spkwb_aig_edd_store_url"
                        value="<?php echo esc_attr( $store_url ); ?>" class="regular-text" />
                    <p class="description"><?php esc_html_e( 'The store to query. Leave empty if Easy Digital Downloads runs on this site.', 'speak2web-ai-gateway' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Test Connection', 'speak2web-ai-gateway' ); ?></th>
                <td>
                    <button type="button" id="aigateway-test-edd" class="button">
                        <?php esc_html_e( 'Test EDD Connection', 'speak2web-ai-gateway' ); ?>
                    </button>
                    <span id="aigateway-test-edd-result" class="aigateway-inline-result"></span>
                </td>
            </tr>
        </table>
        <?php
    }

    /**
     * EDD credentials are saved through the WordPress Settings API: see
     * SPKWB_AIG_Settings_Page::register_settings(), which registers each option
     * with a sanitize callback (credentials are encrypted there).
     */
    public function save_settings(): void {}
}
