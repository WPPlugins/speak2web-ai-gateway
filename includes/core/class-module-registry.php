<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Singleton module registry.
 *
 * Built-in modules (EDD, Site Content) register at plugins_loaded priority 20.
 * Third-party modules hook into the 'spkwb_aig_register_modules' action.
 *
 * Core files never reference specific module names — they call get_all_tools()
 * and get_modules() so new modules appear automatically everywhere:
 * the MCP manifest, the Tools page, and the Abilities API registration.
 */
class SPKWB_AIG_Module_Registry {

    /**
     * Highest tool tier this edition serves: 1 = public, 2 = signed-in
     * customer. There is no administrator tier: remote clients can never run
     * administrative tools, and tools a module declares above this tier are
     * dropped from every manifest and dispatcher.
     */
    const MAX_TIER = 2;

    private static ?SPKWB_AIG_Module_Registry $instance = null;

    /** @var SPKWB_AIG_Base_Provider[] */
    private array $modules = array();

    private function __construct() {}

    public static function instance(): self {
        if ( null === self::$instance ) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    // ── Register a module ─────────────────────────────────────────────────────
    public function register( SPKWB_AIG_Base_Provider $module ): void {
        $this->modules[ $module->get_id() ] = $module;
    }

    // ── Get all tool definitions from all configured modules ──────────────────
    public function get_all_tools(): array {
        $tools = array();
        foreach ( $this->modules as $module ) {
            if ( $module->is_configured() ) {
                foreach ( $module->get_tools() as $key => $tool ) {
                    if ( (int) ( $tool['tier'] ?? 1 ) <= self::MAX_TIER ) {
                        $tools[ $key ] = $tool;
                    }
                }
            }
        }
        return $tools;
    }

    // ── Get all registered module instances (configured or not) ──────────────
    public function get_modules(): array {
        return $this->modules;
    }

    // ── Get a single module by ID ─────────────────────────────────────────────
    public function get_module( string $id ): ?SPKWB_AIG_Base_Provider {
        return $this->modules[ $id ] ?? null;
    }
}
