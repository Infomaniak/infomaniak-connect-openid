<?php
/**
 * Test case for the JWKS fetching, caching and validation resilience.
 *
 * Ports the upstream OpenID Connect Generic 3.12.0/3.12.1 behavior to the
 * plugin's own validator (upstream commits 3017aa8, 6c43107, 7e69814 and the
 * php-jwt 7.3.1 hardening in 0adc960): the last good keys keep working when
 * the JWKS endpoint fails, a token signed with an unknown key triggers one
 * rate-limited refetch, unusable JWKS bodies are never cached, RSA keys
 * below 2048 bits are refused and token times allow for clock skew.
 *
 * The validator is exercised through its public API with the HTTP transport
 * stubbed by an anonymous class override, like test-state-browser-binding.php.
 * No settings object is involved: the validator receives its configuration
 * through its constructor, so the INFOMANIAK_OIDC_* constants cannot leak in.
 *
 * @package Infomaniak_OpenID_Connect
 */

/**
 * Test case for the JWKS resilience.
 */
class Test_Jwks_Resilience extends Infomaniak_OpenID_Connect_TestCase {

    /**
     * The JWKS URI used by every validator created in these tests.
     *
     * @var string
     */
    const JWKS_URI = 'https://idp.example.com/jwks';

    /**
     * Delete the JWKS state and legacy transient around each test.
     *
     * @return void
     */
    public function set_up() {
        parent::set_up();
        $this->delete_stored_state();
    }

    /**
     * Delete the JWKS state and legacy transient after each test.
     *
     * @return void
     */
    public function tear_down() {
        $this->delete_stored_state();
        parent::tear_down();
    }

    /**
     * Remove the JWKS state option and the pre-port legacy transient.
     *
     * @return void
     */
    private function delete_stored_state(): void {
        delete_option( $this->jwks_option_name() );
        delete_transient( 'infomaniak_oidc_jwks_' . md5( self::JWKS_URI ) );
    }

    /**
     * The option holding the JWKS state for the test JWKS URI.
     *
     * @return string
     */
    private function jwks_option_name(): string {
        return 'openid_connect_infomaniak_jwks_' . md5( self::JWKS_URI );
    }

    /**
     * Read the stored JWKS state.
     *
     * @return array
     */
    private function get_state(): array {
        $state = get_option( $this->jwks_option_name(), array() );

        return is_array( $state ) ? $state : array();
    }

    /**
     * Overwrite the stored JWKS state.
     *
     * @param array $state The state to store.
     *
     * @return void
     */
    private function seed_state( array $state ): void {
        update_option( $this->jwks_option_name(), $state, false );
    }

    /**
     * A validator whose JWKS endpoint is replaced by a canned response queue.
     *
     * Every HTTP call counts in the public $requests property. The last
     * response in the queue repeats, so endpoints can keep failing.
     *
     * @param array $responses HTTP responses or WP_Error instances to serve.
     * @param int   $cache_ttl The JWKS cache TTL setting for the validator.
     *
     * @return OpenID_Connect_Infomaniak_JWT_Validator
     */
    private function create_validator( array $responses, int $cache_ttl = 3600 ): OpenID_Connect_Infomaniak_JWT_Validator {
        $logger = $this->createMock( 'OpenID_Connect_Infomaniak_Option_Logger' );

        return new class( self::JWKS_URI, $responses, $logger, $cache_ttl ) extends OpenID_Connect_Infomaniak_JWT_Validator {
            /**
             * Number of HTTP requests made.
             *
             * @var int
             */
            public $requests = 0;

            /**
             * The canned responses, the last of which repeats.
             *
             * @var array
             */
            private $responses;

            /**
             * @param string                                    $jwks_uri  The JWKS endpoint URL.
             * @param array                                     $responses Canned responses.
             * @param OpenID_Connect_Infomaniak_Option_Logger   $logger    Logger.
             * @param int                                       $cache_ttl JWKS cache TTL setting.
             */
            public function __construct( string $jwks_uri, array $responses, $logger, int $cache_ttl ) {
                parent::__construct( $jwks_uri, 'test_client', 'https://idp.example.com', $cache_ttl, false, $logger );
                $this->responses = $responses;
            }

            protected function http_get( $url, $args = array() ) {
                $this->requests++;

                if ( count( $this->responses ) > 1 ) {
                    return array_shift( $this->responses );
                }

                return $this->responses[0];
            }
        };
    }

    /**
     * An HTTP 200 response carrying a JSON body.
     *
     * @param mixed $body The JSON-encodable body.
     *
     * @return array
     */
    private function http_response( $body ): array {
        return array(
            'response' => array( 'code' => 200 ),
            'headers'  => array( 'content-type' => 'application/json' ),
            'body'     => wp_json_encode( $body ),
        );
    }

    /**
     * An HTTP error response with an HTML error page.
     *
     * @param int    $code The response code.
     * @param string $page The page body.
     *
     * @return array
     */
    private function http_error_response( int $code, string $page = '<html><body>Service unavailable</body></html>' ): array {
        return array(
            'response' => array( 'code' => $code ),
            'headers'  => array( 'content-type' => 'text/html' ),
            'body'     => $page,
        );
    }

    /**
     * Generate an RSA key pair.
     *
     * @param int $bits The key size in bits.
     *
     * @return array{private: string, details: array}
     */
    private function generate_rsa_key( int $bits = 2048 ): array {
        $key = openssl_pkey_new(
            array(
                'private_key_bits' => $bits,
                'private_key_type' => OPENSSL_KEYTYPE_RSA,
            )
        );
        $this->assertNotFalse( $key, 'openssl_pkey_new() failed.' );

        $private = '';
        $this->assertTrue( openssl_pkey_export( $key, $private ), 'openssl_pkey_export() failed.' );

        return array(
            'private' => $private,
            'details' => openssl_pkey_get_details( $key ),
        );
    }

    /**
     * Build a JWK for a generated key, without leading zero bytes (RFC 7518).
     *
     * @param array  $key   A generate_rsa_key() result.
     * @param string $kid   The key ID.
     * @param array  $extra Extra JWK members, e.g. a "use".
     *
     * @return array
     */
    private function jwk_for( array $key, string $kid, array $extra = array() ): array {
        return array_merge(
            array(
                'kty' => 'RSA',
                'kid' => $kid,
                'n'   => $this->b64url( ltrim( $key['details']['rsa']['n'], "\x00" ) ),
                'e'   => $this->b64url( ltrim( $key['details']['rsa']['e'], "\x00" ) ),
            ),
            $extra
        );
    }

    /**
     * Base64URL-encode without padding.
     *
     * @param string $data The raw data.
     *
     * @return string
     */
    private function b64url( string $data ): string {
        return rtrim( strtr( base64_encode( $data ), '+/', '-_' ), '=' );
    }

    /**
     * Sign a JWT with an RSA private key.
     *
     * @param array  $claims      The token claims.
     * @param string $private_key A PEM private key.
     * @param string $kid         The key ID for the header.
     * @param string $alg         The header algorithm.
     *
     * @return string
     */
    private function make_token( array $claims, string $private_key, string $kid, string $alg = 'RS256' ): string {
        $claims = array_merge(
            array(
                'iss' => 'https://idp.example.com',
                'sub' => 'user-1',
                'aud' => 'test_client',
                'iat' => time(),
                'exp' => time() + 300,
            ),
            $claims
        );

        $segments = array(
            $this->b64url( (string) wp_json_encode( array( 'alg' => $alg, 'typ' => 'JWT', 'kid' => $kid ) ) ),
            $this->b64url( (string) wp_json_encode( $claims ) ),
        );

        $signature = '';
        $this->assertTrue(
            openssl_sign( $segments[0] . '.' . $segments[1], $signature, $private_key, OPENSSL_ALGO_SHA256 ),
            'openssl_sign() failed.'
        );
        $segments[] = $this->b64url( $signature );

        return implode( '.', $segments );
    }

    /**
     * A state holding one fresh key, for tests that seed a healthy cache.
     *
     * @param array $jwk      The key to store.
     * @param array $override State members to override, by name.
     *
     * @return array
     */
    private function fresh_state( array $jwk, array $override = array() ): array {
        return array_merge(
            array(
                'jwks'     => array( 'keys' => array( $jwk ) ),
                'fetched'  => time() - 400,
                'expires'  => time() + 3600,
                'failures' => 0,
                'retry_at' => 0,
            ),
            $override
        );
    }

    /**
     * Fresh stored keys are used without touching the endpoint.
     */
    public function test_fresh_keys_are_served_without_http() {
        $key = $this->generate_rsa_key();
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key, 'a' ) ) );
        $validator = $this->create_validator( array( $this->http_error_response( 500 ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key['private'], 'a' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims );
        $this->assertSame( 'user-1', $claims['sub'] );
        $this->assertSame( 0, $validator->requests );
    }

    /**
     * A token signed with an unknown key triggers exactly one refetch,
     * and further attempts wait REFRESH_MIN_INTERVAL before refetching.
     */
    public function test_unknown_kid_refetch_is_rate_limited() {
        $key_a = $this->generate_rsa_key();
        $key_b = $this->generate_rsa_key();
        // The endpoint keeps publishing the old key set.
        $validator = $this->create_validator( array( $this->http_response( array( 'keys' => array( $this->jwk_for( $key_a, 'a' ) ) ) ) ) );
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key_a, 'a' ) ) );

        $token = $this->make_token( array(), $key_b['private'], 'b' );

        $first = $validator->validate_id_token( $token );
        $this->assertInstanceOf( WP_Error::class, $first );
        $this->assertSame( 'key-not-found', $first->get_error_code() );
        $this->assertSame( 1, $validator->requests, 'The unknown kid should trigger one refetch.' );

        // Immediately after the refetch, the rate limit blocks another one.
        $second = $validator->validate_id_token( $token );
        $this->assertInstanceOf( WP_Error::class, $second );
        $this->assertSame( 'key-not-found', $second->get_error_code() );
        $this->assertSame( 1, $validator->requests );

        // Once REFRESH_MIN_INTERVAL has passed since the last fetch, it retries.
        $state = $this->get_state();
        $state['fetched'] = time() - 400;
        $this->seed_state( $state );

        $third = $validator->validate_id_token( $token );
        $this->assertInstanceOf( WP_Error::class, $third );
        $this->assertSame( 'key-not-found', $third->get_error_code() );
        $this->assertSame( 2, $validator->requests );
    }

    /**
     * A refetch for an unknown kid that returns the rotated keys makes the token verify.
     */
    public function test_unknown_kid_refetch_picks_up_rotated_keys() {
        $key_a = $this->generate_rsa_key();
        $key_b = $this->generate_rsa_key();
        // The endpoint now publishes only the new key, as after a rotation.
        $validator = $this->create_validator( array( $this->http_response( array( 'keys' => array( $this->jwk_for( $key_b, 'b' ) ) ) ) ) );
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key_a, 'a' ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key_b['private'], 'b' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims );
        $this->assertSame( 'user-1', $claims['sub'] );
        $this->assertSame( 1, $validator->requests );

        $state = $this->get_state();
        $this->assertSame( 'b', $state['jwks']['keys'][0]['kid'], 'The stored keys should have been replaced.' );
        $this->assertSame( 0, $state['failures'] );
    }

    /**
     * When the endpoint fails, the last good keys keep verifying tokens,
     * and the retry backoff blocks further requests during the wait.
     */
    public function test_stale_keys_are_served_while_endpoint_fails() {
        $key = $this->generate_rsa_key();
        // Keys stored an hour ago, past their cache lifetime.
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key, 'a' ), array( 'fetched' => time() - 4000, 'expires' => time() - 1 ) ) );
        $validator = $this->create_validator( array( new WP_Error( 'http_request_failed', 'cURL error 28: Connection timed out' ) ) );

        $token = $this->make_token( array(), $key['private'], 'a' );

        $claims = $validator->validate_id_token( $token );
        $this->assertNotInstanceOf( WP_Error::class, $claims, 'The last good keys should keep working.' );
        $this->assertSame( 1, $validator->requests );

        $state = $this->get_state();
        $this->assertSame( 1, $state['failures'] );
        $this->assertGreaterThanOrEqual( time() + 295, $state['retry_at'] );
        $this->assertLessThanOrEqual( time() + 305, $state['retry_at'] );

        // During the backoff the stale keys are served again, with no new request.
        $claims_again = $validator->validate_id_token( $token );
        $this->assertNotInstanceOf( WP_Error::class, $claims_again );
        $this->assertSame( 1, $validator->requests );
    }

    /**
     * The last good keys also survive the endpoint answering 200 with a
     * body that holds no usable signing key.
     *
     * @dataProvider unusable_jwks_body_provider
     *
     * @param mixed $body The unusable JWKS body.
     */
    public function test_unusable_body_keeps_last_good_keys( $body ) {
        $key = $this->generate_rsa_key();
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key, 'a' ), array( 'fetched' => time() - 4000, 'expires' => time() - 1 ) ) );
        $validator = $this->create_validator( array( $this->http_response( $body ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key['private'], 'a' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims, 'The last good keys should keep working.' );
        $this->assertSame( 'a', $this->get_state()['jwks']['keys'][0]['kid'], 'The unusable body must not replace the keys.' );
        $this->assertSame( 1, $this->get_state()['failures'] );
    }

    /**
     * JWKS bodies without a usable signing key.
     *
     * @return array
     */
    public function unusable_jwks_body_provider() {
        return array(
            'no keys at all'   => array( array( 'keys' => array() ) ),
            'a plain string'   => array( array( 'keys' => array( 'garbage' ) ) ),
            'an encryption key' => array( array( 'keys' => array( array( 'kty' => 'RSA', 'kid' => 'e1', 'n' => 'aaa', 'e' => 'AQAB', 'use' => 'enc' ) ) ) ),
            'no keys member'   => array( array( 'message' => 'maintenance' ) ),
        );
    }

    /**
     * With no keys stored, an unusable body fails the login, is never cached,
     * and the next fetch waits NO_KEYS_RETRY_DELAY.
     */
    public function test_keyless_body_is_never_cached_and_retries_after_60s() {
        $key = $this->generate_rsa_key();
        $validator = $this->create_validator( array( $this->http_response( array( 'keys' => array() ) ) ) );

        $token = $this->make_token( array(), $key['private'], 'a' );

        $first = $validator->validate_id_token( $token );
        $this->assertInstanceOf( WP_Error::class, $first, 'Logins must fail closed without keys.' );
        $this->assertSame( 'jwks-invalid-format', $first->get_error_code() );
        $this->assertSame( 1, $validator->requests );

        $state = $this->get_state();
        $this->assertEmpty( $state['jwks'], 'A body without usable keys must not be stored.' );
        $this->assertSame( 1, $state['failures'] );
        $this->assertGreaterThanOrEqual( time() + 55, $state['retry_at'] );
        $this->assertLessThanOrEqual( time() + 65, $state['retry_at'] );

        // A retry during the wait fails without another request.
        $second = $validator->validate_id_token( $token );
        $this->assertInstanceOf( WP_Error::class, $second );
        $this->assertSame( 1, $validator->requests );

        // Once the wait is over, the endpoint is asked again.
        $state = $this->get_state();
        $state['retry_at'] = time() - 1;
        $this->seed_state( $state );

        $validator->validate_id_token( $token );
        $this->assertSame( 2, $validator->requests );
        $this->assertEmpty( $this->get_state()['jwks'] );
    }

    /**
     * Malformed key entries are skipped instead of raising a PHP 8 TypeError,
     * and a token signed by a key the JWKS describes badly fails cleanly.
     */
    public function test_malformed_jwk_entries_are_skipped_without_fatal() {
        $key_a = $this->generate_rsa_key();
        $jwks = array(
            'keys' => array(
                'garbage-string',
                42,
                array( 'kty' => 'RSA', 'kid' => 'bad', 'n' => array( 'not-a-string' ), 'e' => 'AQAB' ),
                $this->jwk_for( $key_a, 'a' ),
            ),
        );
        $validator = $this->create_validator( array( $this->http_response( $jwks ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key_a['private'], 'a' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims, 'A usable key next to malformed ones must still verify.' );
        $this->assertSame( 'user-1', $claims['sub'] );
    }

    /**
     * A token naming a malformed key fails with a clean error, not a fatal.
     */
    public function test_token_signed_by_malformed_key_fails_cleanly() {
        $key_a = $this->generate_rsa_key();
        $jwks = array(
            'keys' => array(
                array( 'kty' => 'RSA', 'kid' => 'bad', 'n' => array( 'not-a-string' ), 'e' => 'AQAB' ),
                $this->jwk_for( $key_a, 'a' ),
            ),
        );
        $validator = $this->create_validator( array( $this->http_response( $jwks ) ) );
        $other = $this->generate_rsa_key();

        $result = $validator->validate_id_token( $this->make_token( array(), $other['private'], 'bad' ) );

        $this->assertInstanceOf( WP_Error::class, $result );
        $this->assertSame( 'jwk-conversion-failed', $result->get_error_code() );
    }

    /**
     * A JWKS made only of unusable entries is a failed fetch, not a cacheable set.
     */
    public function test_jwks_with_only_unusable_entries_is_not_cached() {
        $key = $this->generate_rsa_key();
        $validator = $this->create_validator(
            array( $this->http_response( array( 'keys' => array( array( 'kty' => 'RSA', 'kid' => 'bad', 'n' => array( 'nope' ), 'e' => 'AQAB' ) ) ) ) )
        );

        $result = $validator->validate_id_token( $this->make_token( array(), $key['private'], 'a' ) );

        $this->assertInstanceOf( WP_Error::class, $result );
        $this->assertSame( 'jwks-invalid-format', $result->get_error_code() );
        $this->assertEmpty( $this->get_state()['jwks'] );
    }

    /**
     * Token times allow for clock skew: slightly expired tokens verify,
     * clearly expired ones do not, and tokens from the future are refused.
     *
     * @dataProvider clock_skew_provider
     *
     * @param string   $scenario The scenario name.
     * @param array    $claims   The extra claims.
     * @param string|null $error The expected error code, null when the token should verify.
     */
    public function test_clock_skew_leeway( $scenario, $claims, $error ) {
        $key = $this->generate_rsa_key();
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key, 'a' ) ) );
        $validator = $this->create_validator( array( $this->http_error_response( 500 ) ) );

        $result = $validator->validate_id_token( $this->make_token( $claims, $key['private'], 'a' ) );

        if ( null === $error ) {
            $this->assertNotInstanceOf( WP_Error::class, $result, "Scenario $scenario should accept the token." );
        } else {
            $this->assertInstanceOf( WP_Error::class, $result, "Scenario $scenario should refuse the token." );
            $this->assertSame( $error, $result->get_error_code() );
        }
    }

    /**
     * Clock skew scenarios, within and beyond the allowed leeway.
     *
     * @return array
     */
    public function clock_skew_provider() {
        return array(
            'exp 30s in the past'        => array( 'within-leeway', array( 'exp' => time() - 30 ), null ),
            'exp 90s in the past'        => array( 'beyond-leeway', array( 'exp' => time() - 90 ), 'token-expired' ),
            'iat 2min in the future'     => array( 'future-iat', array( 'iat' => time() + 120 ), 'token-not-yet-valid' ),
            'nbf 2min in the future'     => array( 'future-nbf', array( 'nbf' => time() + 120 ), 'token-not-yet-valid' ),
            'nbf 30s in the future'      => array( 'nbf-within-leeway', array( 'nbf' => time() + 30 ), null ),
            'future iat with safe nbf'   => array( 'future-iat-with-nbf', array( 'nbf' => time() + 30, 'iat' => time() + 120 ), 'token-not-yet-valid' ),
        );
    }

    /**
     * RSA signing keys below 2048 bits are refused.
     */
    public function test_rsa_key_below_2048_bits_is_rejected() {
        $weak = $this->generate_rsa_key( 1024 );
        $validator = $this->create_validator( array( $this->http_response( array( 'keys' => array( $this->jwk_for( $weak, 'weak' ) ) ) ) ) );

        $result = $validator->validate_id_token( $this->make_token( array(), $weak['private'], 'weak' ) );

        $this->assertInstanceOf( WP_Error::class, $result );
        $this->assertSame( 'rsa-key-too-short', $result->get_error_code() );
    }

    /**
     * While keys are stored, the retry wait doubles with each failure, up to an hour.
     *
     * @dataProvider backoff_provider
     *
     * @param int $stored_failures The failure count already stored.
     * @param int $expected_delay  The expected wait after the next failure.
     */
    public function test_retry_backoff_doubles_with_each_failure( $stored_failures, $expected_delay ) {
        $key = $this->generate_rsa_key();
        $validator = $this->create_validator( array( new WP_Error( 'http_request_failed', 'cURL error 28: Connection timed out' ) ) );
        $this->seed_state(
            $this->fresh_state(
                $this->jwk_for( $key, 'a' ),
                array( 'fetched' => time() - 4000, 'expires' => time() - 1, 'failures' => $stored_failures )
            )
        );
        $token = $this->make_token( array(), $key['private'], 'a' );

        $claims = $validator->validate_id_token( $token );

        $this->assertNotInstanceOf( WP_Error::class, $claims, 'The stale keys should keep working despite the failure.' );

        $state = $this->get_state();
        $this->assertSame( $stored_failures + 1, $state['failures'] );
        $this->assertGreaterThanOrEqual( time() + $expected_delay - 2, $state['retry_at'] );
        $this->assertLessThanOrEqual( time() + $expected_delay + 2, $state['retry_at'] );
    }

    /**
     * Failure counts and the wait they should produce: 5 minutes doubling,
     * capped at one hour.
     *
     * @return array
     */
    public function backoff_provider() {
        return array(
            'first failure'  => array( 0, 300 ),
            'second failure' => array( 1, 600 ),
            'third failure'  => array( 2, 1200 ),
            'fourth failure' => array( 3, 2400 ),
            'capped at 1h'   => array( 5, 3600 ),
        );
    }

    /**
     * A JWKS Cache TTL of zero or less must not prevent the unknown-kid
     * refetch from picking up rotated keys.
     */
    public function test_ttl_zero_still_refetches_unknown_kid() {
        $key_a = $this->generate_rsa_key();
        $key_b = $this->generate_rsa_key();
        $validator = $this->create_validator( array( $this->http_response( array( 'keys' => array( $this->jwk_for( $key_b, 'b' ) ) ) ) ), 0 );
        // Keys that never expire, last fetched more than REFRESH_MIN_INTERVAL ago.
        $this->seed_state( $this->fresh_state( $this->jwk_for( $key_a, 'a' ), array( 'expires' => 0 ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key_b['private'], 'b' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims, 'Rotated keys must be found even with a TTL of zero.' );
        $this->assertSame( 1, $validator->requests );
        $this->assertSame( 0, $this->get_state()['expires'], 'A TTL of zero keeps the keys unexpiring.' );
    }

    /**
     * Keys cached by earlier versions in a transient migrate into the state,
     * count as expired, and keep working when a fresh fetch fails.
     */
    public function test_legacy_transient_keys_migrate_and_keep_working() {
        $key = $this->generate_rsa_key();
        set_transient( 'infomaniak_oidc_jwks_' . md5( self::JWKS_URI ), array( 'keys' => array( $this->jwk_for( $key, 'a' ) ) ), 3600 );
        // The endpoint fails, so the migrated keys are the only ones available.
        $validator = $this->create_validator( array( new WP_Error( 'http_request_failed', 'cURL error 28: Connection timed out' ) ) );

        $claims = $validator->validate_id_token( $this->make_token( array(), $key['private'], 'a' ) );

        $this->assertNotInstanceOf( WP_Error::class, $claims, 'The migrated keys should keep the login working.' );

        $state = $this->get_state();
        $this->assertSame( 'a', $state['jwks']['keys'][0]['kid'] );
        $this->assertSame( 1, $state['expires'], 'Migrated keys count as expired.' );
        $this->assertFalse( get_transient( 'infomaniak_oidc_jwks_' . md5( self::JWKS_URI ) ), 'The legacy transient should be deleted.' );
    }
}
