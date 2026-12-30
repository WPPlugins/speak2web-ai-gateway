=== speak2web AI Gateway ===
Contributors: mspanwa2
Tags: mcp, ai, claude, chatgpt, easy digital downloads
Requires at least: 6.0
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

MCP server for WordPress: connect Claude, ChatGPT and Gemini to your content and EDD store. Users sign in and see only their own data.

== Description ==

speak2web AI Gateway turns your WordPress site into an MCP (Model Context Protocol) server. Add your site as a custom connector in Claude, ChatGPT, Gemini or any MCP client, sign in with your WordPress account, and the AI app can search and read your published content and, if you run an Easy Digital Downloads store, look up the signed-in customer's own orders, licenses and subscriptions.

Every tool is either public (site content, product catalogue) or limited to the signed-in person's own data. AI apps never get administrator access, so connecting one cannot change your site or expose other customers.

No account with speak2web, no API key and no subscription: the plugin runs entirely on your own site.

= Features =

* **Standard MCP server** (JSON-RPC 2.0, Streamable HTTP) at `/wp-json/speak2web-ai-gateway/v1/mcp-server`.
* **Sign in from the AI app** with OAuth 2.1 and PKCE: discovery documents, dynamic client registration and client ID metadata documents, so Claude, ChatGPT and Gemini connect with a WordPress login and a consent screen.
* **Generated access tokens**: generate a signed token (24 hours or 7 days) or download a ready-made Claude Desktop config.
* **No remote administration**: Tier 1 public tools and Tier 2 tools scoped to the signed-in user's own data. There are no administrator tools: no token, not even one an administrator generates, gives an AI app administrator access to the site.
* **Site content tools**: `search` and `fetch` over your published posts and pages, the tool names ChatGPT connectors expect.
* **Easy Digital Downloads tools**: products, prices and checkout links; the signed-in customer's orders, cart, licenses, subscriptions and update status.
* **Optional public MCP server** (off by default): a no-login endpoint that serves only read-only, non-personal tools such as site search and the product catalogue.
* **Brute-force protection**: failed password sign-ins on the token endpoint are rate limited per IP with a per-username backstop and automatic IP lockout; the unauthenticated OAuth endpoints (client registration and token) are rate limited per IP too.
* **Token revocation**: cut off every token for an account at once.
* **Encrypted credentials**: EDD API keys are stored encrypted (AES-256 with an HMAC), keyed to your site's WordPress salts.
* **HTTPS enforcement** and a **global kill switch**.
* **Host compatibility check**: detects hosting firewalls that block AI clients and gives you a message to send to your host.
* **Tool tester, tool manifest and system status** screens for troubleshooting.
* **Extensible**: other plugins can add their own tools with the `spkwb_aig_register_modules` action. On WordPress 6.9 and later the EDD tools are also registered with the WordPress Abilities API.

= About speak2web =

speak2web AI Gateway is made by [speak2web](https://speak2web.com/). We build AI assistants, voice and search tools for WordPress. Visit [speak2web.com](https://speak2web.com/) to learn more about us and our other plugins.

[AI Gateway Pro](https://speak2web.com/ai-gateway) is a separate plugin from speak2web, available free of charge after registering on speak2web.com. It connects more systems than this plugin: WooCommerce, Jira, LatePoint, Calendly and Acuity, plus AI Concierge integration. You do not need it: everything in this plugin works fully on its own. If AI Gateway Pro is installed and active, this plugin pauses itself so only one gateway runs.

== External services ==

speak2web AI Gateway does not contact speak2web or any other service on its own. It sends no usage data, has no licence check and does not check for updates outside WordPress.org. It makes outgoing HTTP requests only in these cases:

**Easy Digital Downloads store (only if you configure it).** When you enter an EDD API key and token on the EDD tab, the plugin calls the EDD REST API of the store URL you enter there (by default this site itself) to answer AI tool calls and the "Test connection" button. It sends the API key and token, and depending on the tool the signed-in customer's email address, a license key or a product ID. The store is run by you; no third party is involved. EDD documentation: https://easydigitaldownloads.com/docs/edd-rest-api-introduction/ - Easy Digital Downloads privacy policy: https://easydigitaldownloads.com/privacy-policy/

**AI app sign-in metadata (only while someone connects an AI app).** When an AI app such as Claude, ChatGPT or Gemini starts an OAuth sign-in using a client ID metadata document, the AI app supplies an HTTPS URL as its client ID, and the plugin fetches that URL once (then caches it for an hour) to read the app's name and allowed redirect addresses, as the MCP authorization specification requires. Nothing about your site or users is sent beyond a standard HTTP GET request. The URL belongs to the AI app the user is connecting, for example:

* Anthropic (Claude): Terms https://www.anthropic.com/legal/consumer-terms - Privacy https://www.anthropic.com/legal/privacy
* OpenAI (ChatGPT): Terms https://openai.com/policies/terms-of-use - Privacy https://openai.com/policies/privacy-policy
* Google (Gemini): Terms https://policies.google.com/terms - Privacy https://policies.google.com/privacy

**Requests to your own site.** The host compatibility check on the MCP Server tab sends test requests to your own site's discovery URL to detect hosting firewalls. They go only to your own site.

The AI apps themselves receive the tool results they ask for, under their own terms; the plugin only answers requests from apps that a user has signed in or given a token to (or, if you turn it on, the public read-only server).

== Installation ==

1. Install and activate speak2web AI Gateway from Plugins > Add New.
2. Make sure your site uses HTTPS (required by default and by the AI apps).
3. Go to AI Gateway > Settings > MCP Server. Check that the host compatibility check passed, then copy the endpoint URL.
4. In Claude, ChatGPT or Gemini, add a custom connector (MCP server) with that URL and sign in with your WordPress account when asked.
5. Optional: on the EDD tab, enter your Easy Digital Downloads API key and token to enable the store tools, then click Test EDD Connection.

= Connecting an AI app =

* **Claude (web and desktop)**: Settings > Connectors > Add custom connector, paste the endpoint URL, then click Connect and sign in.
* **ChatGPT**: in Settings > Apps & Connectors, turn on developer mode, create a connector with the endpoint URL and choose OAuth sign-in.
* **Claude Desktop with a config file**: on the MCP Server tab, click Download Claude Desktop config and follow the four steps shown there (needs Node.js).
* **Claude Code and other clients that accept headers**: generate a token on the MCP Server tab and copy the HTTP config snippet.

If the connection fails, see "The AI app cannot connect" in the FAQ.

== Frequently Asked Questions ==

= Which AI apps work? =

Any client that supports remote MCP servers over HTTP: Claude (web, desktop and Claude Code), ChatGPT connectors, Gemini and others. Claude Desktop can also use the downloadable config file on the MCP Server tab (it needs Node.js).

= Can an AI app see other customers' data? =

No. Tier 2 tools only ever return the signed-in user's own data. There are no administrator tools, and every token gives customer-level access only, even for administrator accounts.

= Do I need Easy Digital Downloads? =

No. Without EDD the plugin still offers the site content `search` and `fetch` tools. The EDD tools appear once you enter EDD API credentials.

= The AI app cannot connect. =

Open AI Gateway > Settings > MCP Server. If the host compatibility check reports a block, your hosting firewall refuses AI clients: copy the support message and send it to your host. Also check that HTTPS is active and the gateway is enabled.

= Is the public MCP server safe? =

It is off by default. When on, it serves only read-only tools that never return personal data (site search, product catalogue, prices and checkout links). It never needs or accepts a login.

= What is removed when I delete the plugin? =

All of the plugin's settings, encrypted credentials, registered AI apps, rate-limit data, transients and user meta. Deactivating keeps your settings.

= How is this different from AI Gateway Pro? =

This plugin covers your site content and Easy Digital Downloads. AI Gateway Pro, a separate plugin from speak2web.com (free after registering), adds WooCommerce, Jira, LatePoint, Calendly, Acuity and AI Concierge. Use one or the other: when Pro is active, this plugin pauses itself.

= How do I add my own tools? =

Extend `SPKWB_AIG_Base_Provider` and register your module on the `spkwb_aig_register_modules` action. Your tools then follow the same tier rules.

== Screenshots ==

1. MCP Server tab: the endpoint URL to paste into Claude, ChatGPT or Gemini, generated access tokens and a ready-made client config.
2. The sign-in consent screen an AI app opens on your site. Administrators also get customer-level access only.
3. Easy Digital Downloads settings with a connection test.
4. Security settings: failed sign-in limits and IP lockout.
5. Tool Tester: run any tool with your own account and see the raw result.
6. System Status: HTTPS, gateway status, active tools, locked IPs and token revocation.

== Changelog ==

= 1.0.1 =
* Fix: the sign-in consent screen no longer suggests that an administrator token gives administrator access. AI apps never get administrator access.
* The consent screen lists the data a connection can read (orders, licenses, subscriptions, account details).
* System Status now lists tools as public or own data.
* Clearer description of AI Gateway Pro on the settings screen.

= 1.0.0 =
* First release on WordPress.org: MCP server with OAuth 2.1 sign-in, generated tokens, tiered security model, site content and Easy Digital Downloads tools, optional public read-only server, rate limiting, encrypted credentials and diagnostics.

== Upgrade Notice ==

= 1.0.1 =
Clearer consent screen and System Status wording.

= 1.0.0 =
First WordPress.org release.
