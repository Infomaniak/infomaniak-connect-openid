<?php
/**
 * Test case for the OAuth state browser binding (login CSRF fix).
 *
 * Regression tests for upstream WPSEC-2026-3299 "Login Cross-Site Request
 * Forgery via OAuth State Parameter" (OpenID Connect Generic 3.11.4): without
 * a binding between the state and the browser that started the login, an
 * attacker could have a victim complete an authorization the attacker
 * started, logging the victim into the attacker's account.
 *
 * @package Infomaniak_OpenID_Connect
 */

/**
 * Test case for the OAuth state browser binding.
 */
class Test_State_Browser_Binding extends Infomaniak_OpenID_Connect_TestCase {

    /**
     * Create a client whose header and cookie output can be controlled.
     *
     * @param bool                                         $headers_sent Whether headers count as already sent.
     * @param OpenID_Connect_Infomaniak_Option_Logger|null $logger       Logger, or null for a mock.
     *
     * @return OpenID_Connect_Infomaniak_Client
     */
    private function create_client( bool $headers_sent = false, $logger = null ): OpenID_Connect_Infomaniak_Client {
        $logger = $logger ?? $this->createMock( 'OpenID_Connect_Infomaniak_Option_Logger' );

        return new class( $headers_sent, $logger ) extends OpenID_Connect_Infomaniak_Client {
            /**
             * @var bool
             */
            public $sent;

            /**
             * @param bool                                      $headers_sent Whether headers count as already sent.
             * @param OpenID_Connect_Infomaniak_Option_Logger   $logger       Logger.
             */
            public function __construct( bool $headers_sent, $logger ) {
                $this->sent = $headers_sent;
                parent::__construct(
                    'test_client',
                    'test_secret',
                    'openid',
                    'https://idp.example.com/authorize',
                    '',
                    'https://idp.example.com/token',
                    'https://example.com/callback',
                    '',
                    '',
                    '',
                    3600,
                    false,
                    180,
                    $logger
                );
            }

            protected function headers_sent() {
                return $this->sent;
            }

            protected function send_browser_cookie( $browser_id ) {
            }
        };
    }

    /**
     * Build a client wrapper whose client can be told headers are already sent.
     *
     * @param bool  $headers_sent       Whether headers count as already sent.
     * @param array $settings_overrides Optional settings overrides.
     *
     * @return array{0: OpenID_Connect_Infomaniak_Client_Wrapper, 1: OpenID_Connect_Infomaniak_Client}
     */
    private function create_wrapper( bool $headers_sent = false, array $settings_overrides = array() ): array {
        $client = $this->create_client( $headers_sent );

        /*
         * The real settings class copies the INFOMANIAK_OIDC_* constants over its
         * values, and the plugin file defines some of them unconditionally at load
         * (others are defined irreversibly by test-settings-page.php). Use the
         * mocked-settings pattern from test-account-linking.php so these tests are
         * independent of both constants and stored options.
         */
        $settings_values = array_merge(
            array(
                'endpoint_login' => 'https://idp.example.com/authorize',
                'scope'          => 'openid',
                'client_id'      => 'test_client',
                'acr_values'     => '',
            ),
            $settings_overrides
        );
        $mock_settings = $this->createMock( 'OpenID_Connect_Infomaniak_Option_Settings' );
        $mock_settings->method( '__get' )->willReturnCallback(
            static function ( $key ) use ( $settings_values ) {
                return isset( $settings_values[ $key ] ) ? $settings_values[ $key ] : null;
            }
        );
        $mock_settings->method( '__isset' )->willReturnCallback(
            static function ( $key ) use ( $settings_values ) {
                return isset( $settings_values[ $key ] );
            }
        );

        return array(
            new OpenID_Connect_Infomaniak_Client_Wrapper( $client, $mock_settings, $this->createMock( 'OpenID_Connect_Infomaniak_Option_Logger' ) ),
            $client,
        );
    }

    /**
     * Start a login in the current browser and return its state.
     *
     * @param OpenID_Connect_Infomaniak_Client $client The client.
     *
     * @return string
     */
    private function start_bound_state( OpenID_Connect_Infomaniak_Client $client ): string {
        $state = $client->new_state( home_url() );
        $client->bind_state( $state, $client->ensure_browser_id() );

        return $state;
    }

    /**
     * Clear the browser cookie after each state test.
     *
     * @return void
     */
    private function clear_browser_cookie(): void {
        unset( $_COOKIE[ OpenID_Connect_Infomaniak_Client::BROWSER_COOKIE ] );
    }

    /**
     * Run handle_login_init() and return where it redirected.
     *
     * @param OpenID_Connect_Infomaniak_Client_Wrapper $wrapper The client wrapper.
     *
     * @return string
     */
    private function capture_login_init_redirect( OpenID_Connect_Infomaniak_Client_Wrapper $wrapper ): string {
        $captured = null;
        $capture = static function ( $location ) use ( &$captured ) {
            $captured = $location;
            throw new RuntimeException( 'redirect_intercepted' );
        };
        add_filter( 'wp_redirect', $capture );

        try {
            $wrapper->handle_login_init();
        } catch ( RuntimeException $redirect ) {
            // Expected: thrown to prevent exit() after the redirect.
        }

        remove_filter( 'wp_redirect', $capture );

        return $captured ?? '';
    }

    /**
     * Get a single query argument from a URL.
     *
     * @param string $url The URL.
     * @param string $key The query argument.
     *
     * @return string
     */
    private function get_query_arg( string $url, string $key ): string {
        parse_str( (string) wp_parse_url( $url, PHP_URL_QUERY ), $query );

        return isset( $query[ $key ] ) && is_string( $query[ $key ] ) ? $query[ $key ] : '';
    }

    /**
     * A state is accepted once, in the browser that started the login.
     */
    public function test_check_state_accepts_state_once_in_starting_browser() {
        $this->clear_browser_cookie();
        $client = $this->create_client();
        $state = $this->start_bound_state( $client );

        $this->assertTrue( $client->check_state( $state ), 'The starting browser should be accepted.' );
        $this->assertFalse( $client->check_state( $state ), 'A state should only be accepted once.' );

        $this->clear_browser_cookie();
    }

    /**
     * A state returned in a different browser is refused.
     */
    public function test_check_state_refuses_other_browser() {
        $this->clear_browser_cookie();
        $client = $this->create_client();
        $state = $this->start_bound_state( $client );

        $_COOKIE[ OpenID_Connect_Infomaniak_Client::BROWSER_COOKIE ] = str_repeat( 'a', 32 );
        $this->assertFalse( $client->check_state( $state ), 'Another browser should be refused.' );

        $this->clear_browser_cookie();
        $this->assertFalse( $client->check_state( $state ), 'A browser without the cookie should be refused.' );
    }

    /**
     * A state that was never linked to a browser is refused.
     */
    public function test_check_state_refuses_unbound_state() {
        $this->clear_browser_cookie();
        $client = $this->create_client();
        $client->ensure_browser_id();
        $state = $client->new_state( home_url() );

        $this->assertFalse( $client->check_state( $state ) );

        $this->clear_browser_cookie();
    }

    /**
     * Malformed state values are refused without touching storage.
     */
    public function test_check_state_refuses_malformed_state() {
        $client = $this->create_client();

        $this->assertFalse( $client->check_state( '../etc' ) );
        $this->assertFalse( $client->check_state( array( 'a' ) ) );
    }

    /**
     * The browser cookie is created only while headers can still be sent, and reused after.
     */
    public function test_ensure_browser_id() {
        $this->clear_browser_cookie();

        $this->assertSame( '', $this->create_client( true )->ensure_browser_id(), 'No cookie can be set after headers are sent.' );

        $browser_id = $this->create_client()->ensure_browser_id();
        $this->assertMatchesRegularExpression( '/^[a-f0-9]{32}$/', $browser_id );
        $this->assertSame( $browser_id, $this->create_client( true )->ensure_browser_id(), 'An existing cookie should be reused.' );

        $this->clear_browser_cookie();
    }

    /**
     * A failed state binding check logs which part of the check failed.
     *
     * @dataProvider failed_state_reason_provider
     *
     * @param string $scenario The failure to set up.
     * @param string $reason   The expected log message.
     */
    public function test_check_state_logs_failure_reason( $scenario, $reason ) {
        $this->clear_browser_cookie();
        $logger = $this->createMock( 'OpenID_Connect_Infomaniak_Option_Logger' );
        $logger->expects( $this->once() )
            ->method( 'log' )
            ->with( $reason, 'invalid-state' );

        $client = $this->create_client( false, $logger );
        $browser_id = $client->ensure_browser_id();
        $state = $client->new_state( home_url() );

        if ( 'missing-cookie' === $scenario ) {
            $client->bind_state( $state, $browser_id );
            $this->clear_browser_cookie();
        } elseif ( 'other-browser' === $scenario ) {
            $client->bind_state( $state, $browser_id );
            $_COOKIE[ OpenID_Connect_Infomaniak_Client::BROWSER_COOKIE ] = str_repeat( 'a', 32 );
        }

        $this->assertFalse( $client->check_state( $state ) );

        $this->clear_browser_cookie();
    }

    /**
     * State binding failures and their log messages.
     *
     * @return array
     */
    public function failed_state_reason_provider() {
        return array(
            'state not bound'      => array( 'unbound', 'State is not linked to a browser.' ),
            'browser cookie lost'  => array( 'missing-cookie', 'Browser cookie missing from the request.' ),
            'other browser cookie' => array( 'other-browser', 'Browser cookie does not match the state.' ),
        );
    }

    /**
     * Deleting a state removes everything stored with it.
     */
    public function test_delete_state() {
        $this->clear_browser_cookie();
        $client = $this->create_client();
        $state = $this->start_bound_state( $client );
        $client->set_state_url( $state, 'https://idp.example.com/authorize' );

        $client->delete_state( $state );

        $this->assertFalse( get_transient( 'infomaniak-connect-openid-state--' . $state ) );
        $this->assertFalse( $client->is_state_bound( $state ) );
        $this->assertSame( '', $client->get_state_url( $state ) );

        $this->clear_browser_cookie();
    }

    /**
     * When the cookie can be set, the IDP URL is returned and its state linked to the browser.
     */
    public function test_get_authentication_url_links_state_to_browser() {
        $this->clear_browser_cookie();
        list( $wrapper, $client ) = $this->create_wrapper( false );

        $url = $wrapper->get_authentication_url();
        $state = $this->get_query_arg( $url, 'state' );

        $this->assertStringStartsWith( 'https://idp.example.com/authorize?', $url );
        $this->assertTrue( $client->is_state_bound_to_browser( $state ) );
        $this->assertSame( $client->get_nonce( $state ), $this->get_query_arg( $url, 'nonce' ), 'The URL should carry the nonce stored for its state.' );

        $this->clear_browser_cookie();
    }

    /**
     * An existing cookie links the state even after headers are sent.
     */
    public function test_get_authentication_url_uses_existing_cookie_after_headers_sent() {
        $_COOKIE[ OpenID_Connect_Infomaniak_Client::BROWSER_COOKIE ] = str_repeat( 'b', 32 );
        list( $wrapper, $client ) = $this->create_wrapper( true );

        $url = $wrapper->get_authentication_url();

        $this->assertStringStartsWith( 'https://idp.example.com/authorize?', $url );
        $this->assertTrue( $client->is_state_bound_to_browser( $this->get_query_arg( $url, 'state' ) ) );

        $this->clear_browser_cookie();
    }

    /**
     * Without a cookie and with headers sent, the login starts through the login page,
     * which links the state and continues to the IDP URL built at render time.
     */
    public function test_login_start_links_state_and_redirects_to_idp_url() {
        $this->clear_browser_cookie();
        list( $render_wrapper ) = $this->create_wrapper( true );

        $add_hint = static function ( $url ) {
            return add_query_arg( 'kc_idp_hint', 'render-time', $url );
        };
        add_filter( 'infomaniak-connect-openid-auth-url', $add_hint );
        $start_url = $render_wrapper->get_authentication_url();
        remove_filter( 'infomaniak-connect-openid-auth-url', $add_hint );

        $this->assertStringStartsWith( wp_login_url(), $start_url );
        $state = $this->get_query_arg( $start_url, OpenID_Connect_Infomaniak_Client_Wrapper::LOGIN_START_QUERY_VAR );

        list( $login_wrapper, $login_client ) = $this->create_wrapper( false );
        $_GET = array(
            OpenID_Connect_Infomaniak_Client_Wrapper::LOGIN_START_QUERY_VAR => $state,
            'login_hint' => 'user@example.com',
            'state'      => 'attacker-state',
            'client_id'  => 'attacker-client',
        );
        $redirect = $this->capture_login_init_redirect( $login_wrapper );
        $_GET = array();

        $this->assertStringStartsWith( 'https://idp.example.com/authorize?', $redirect );
        $this->assertSame( $state, $this->get_query_arg( $redirect, 'state' ), 'The plugin state must not be overridden.' );
        $this->assertSame( 'test_client', $this->get_query_arg( $redirect, 'client_id' ), 'The client ID must not be overridden.' );
        $this->assertSame( 'render-time', $this->get_query_arg( $redirect, 'kc_idp_hint' ), 'Render-time filters should still apply.' );
        $this->assertSame( 'user@example.com', $this->get_query_arg( $redirect, 'login_hint' ), 'Extra arguments should pass through.' );
        $this->assertTrue( $login_client->is_state_bound_to_browser( $state ) );

        $this->clear_browser_cookie();
    }

    /**
     * A login start link already used by another browser is refused.
     */
    public function test_login_start_refuses_state_linked_to_other_browser() {
        $this->clear_browser_cookie();
        list( $render_wrapper, $client ) = $this->create_wrapper( true );
        $state = $this->get_query_arg( $render_wrapper->get_authentication_url(), OpenID_Connect_Infomaniak_Client_Wrapper::LOGIN_START_QUERY_VAR );
        $client->bind_state( $state, str_repeat( 'c', 32 ) );

        list( $login_wrapper ) = $this->create_wrapper( false );
        $_GET = array( OpenID_Connect_Infomaniak_Client_Wrapper::LOGIN_START_QUERY_VAR => $state );
        $redirect = $this->capture_login_init_redirect( $login_wrapper );
        $_GET = array();

        $this->assertStringContainsString( 'login-error=invalid-state', $redirect );

        $this->clear_browser_cookie();
    }

    /**
     * A login start link with a malformed state is refused.
     */
    public function test_login_start_refuses_malformed_state() {
        list( $login_wrapper ) = $this->create_wrapper( false );
        $_GET = array( OpenID_Connect_Infomaniak_Client_Wrapper::LOGIN_START_QUERY_VAR => '../etc' );
        $redirect = $this->capture_login_init_redirect( $login_wrapper );
        $_GET = array();

        $this->assertStringContainsString( 'login-error=invalid-state', $redirect );
    }

    /**
     * The login page sets the browser cookie and does nothing else without a start argument.
     */
    public function test_login_init_sets_browser_cookie() {
        $this->clear_browser_cookie();
        list( $wrapper, $client ) = $this->create_wrapper( false );
        $_GET = array();

        $this->assertSame( '', $this->capture_login_init_redirect( $wrapper ) );
        $this->assertNotSame( '', $client->get_browser_id() );

        $this->clear_browser_cookie();
    }
}
