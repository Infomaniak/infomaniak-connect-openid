<?php
/**
 * Test case for account linking and identity lookup security.
 *
 * Regression tests for the upstream OpenID Connect Generic advisories:
 * - GHSA-j5hg-4fgw-54f9: account takeover through unverified email account linking.
 * - GHSA-7h3w-484c-q8f4 (CVE-2026-143989): authentication bypass via subject
 *   identity user lookup that relied on case/accent-insensitive database matching.
 *
 * @package Infomaniak_OpenID_Connect
 */

/**
 * Test case for account linking and identity lookup security.
 */
class Test_Account_Linking extends Infomaniak_OpenID_Connect_TestCase {

    /**
     * Identities looked up for a user whose stored identity is subject-abc.
     *
     * @return array<string, array{0: string, 1: bool}>
     */
    public function user_by_identity_provider(): array {
        return array(
            'same identity'         => array( 'subject-abc', true ),
            'different letter case' => array( 'Subject-ABC', false ),
            'accented letter'       => array( 'subject-äbc', false ),
        );
    }

    /**
     * A user is found by identity only when the stored identity is the same string.
     *
     * @dataProvider user_by_identity_provider
     *
     * @param string $subject_identity The identity to look up.
     * @param bool   $found            Whether the user should be found.
     */
    public function test_get_user_by_identity_requires_same_identity( string $subject_identity, bool $found ) {
        $user_id = self::factory()->user->create();
        update_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', 'subject-abc' );

        $result = $this->plugin->client_wrapper->get_user_by_identity( $subject_identity );

        if ( $found ) {
            $this->assertInstanceOf( WP_User::class, $result );
            $this->assertSame( $user_id, $result->ID );
        } else {
            $this->assertFalse( $result );
        }
    }

    /**
     * Of two users with similar identities, the one with the same identity is found.
     */
    public function test_get_user_by_identity_picks_same_identity_among_similar() {
        $other_id = self::factory()->user->create();
        update_user_meta( $other_id, 'infomaniak-connect-openid-subject-identity', 'Subject-ABC' );
        $user_id = self::factory()->user->create();
        update_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', 'subject-abc' );

        $wrapper = $this->plugin->client_wrapper;

        $this->assertSame( $user_id, $wrapper->get_user_by_identity( 'subject-abc' )->ID );
        $this->assertSame( $other_id, $wrapper->get_user_by_identity( 'Subject-ABC' )->ID );
    }

    /**
     * An existing user is linked when the IDP confirms the email is verified.
     */
    public function test_link_existing_user_by_email_verified_links() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'email_verified'     => true,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertInstanceOf( WP_User::class, $result );
        $this->assertSame( $user_id, $result->ID );
        $this->assertSame( 'new-subject', get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * Linking is refused when the IDP states the email is not verified.
     */
    public function test_link_existing_user_by_email_unverified_rejected() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'email_verified'     => false,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( 'link-email-not-verified', $result->get_error_code() );
        $this->assertEmpty( get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * Linking requires the opt-in when the IDP does not state email verification.
     */
    public function test_link_existing_user_by_email_unstated_requires_opt_in() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( 'link-requires-verified-email', $result->get_error_code() );
        $this->assertEmpty( get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * The opt-in allows linking when the IDP does not state email verification.
     */
    public function test_link_existing_user_unverified_opt_in_links() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper( array( 'link_unverified_users' => 1 ) )->create_new_user( 'new-subject', $user_claim );

        $this->assertInstanceOf( WP_User::class, $result );
        $this->assertSame( $user_id, $result->ID );
    }

    /**
     * Email matches that only exist through database collation are not linked.
     *
     * @dataProvider look_alike_email_provider
     *
     * @param string $claim_email The email claim.
     * @param string $error_code  The expected error code.
     */
    public function test_link_existing_user_by_email_requires_same_address( string $claim_email, string $error_code ) {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => $claim_email,
            'email_verified'     => true,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( $error_code, $result->get_error_code() );
        $this->assertEmpty( get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * Emails that differ beyond ASCII letter case.
     *
     * The look-alike case only reaches the linking comparison because the
     * database matches the accented address to the stored one (WordPress
     * default collations are accent-insensitive). On an accent-sensitive
     * collation the claim would not match any user and fall through to
     * user creation instead.
     *
     * @return array<string, array{0: string, 1: string}>
     */
    public function look_alike_email_provider(): array {
        return array(
            'accented letter' => array( 'lińked@example.com', 'link-user-mismatch' ),
        );
    }

    /**
     * ASCII letter case differences still link, as they are the same address.
     */
    public function test_link_existing_user_by_email_ignores_letter_case() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        $user_claim = array(
            'email'              => 'Linked@Example.com',
            'email_verified'     => true,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertInstanceOf( WP_User::class, $result );
        $this->assertSame( $user_id, $result->ID );
    }

    /**
     * A user already linked to a different IDP identity is never re-linked.
     */
    public function test_link_existing_user_never_replaces_identity() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        update_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', 'existing-subject' );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'email_verified'     => true,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( 'link-identity-mismatch', $result->get_error_code() );
        $this->assertSame( 'existing-subject', get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * A user already linked to the same IDP identity can log in again.
     */
    public function test_link_existing_user_with_same_identity() {
        $user_id = self::factory()->user->create( array( 'user_email' => 'linked@example.com' ) );
        update_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', 'new-subject' );
        $user_claim = array(
            'email'              => 'linked@example.com',
            'email_verified'     => true,
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper()->create_new_user( 'new-subject', $user_claim );

        $this->assertInstanceOf( WP_User::class, $result );
        $this->assertSame( $user_id, $result->ID );
    }

    /**
     * Linking by user name always requires the opt-in.
     */
    public function test_link_existing_user_by_username_requires_opt_in() {
        $user_id = self::factory()->user->create( array( 'user_login' => 'idp-user' ) );
        $user_claim = array(
            'email'              => 'someone@example.com',
            'preferred_username' => 'idp-user',
        );

        $result = $this->create_linking_wrapper( array( 'identify_with_username' => 1 ) )->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( 'link-requires-verified-email', $result->get_error_code() );
        $this->assertEmpty( get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * Linking by user name requires the same name, including trailing spaces.
     */
    public function test_link_existing_user_by_username_requires_same_name() {
        $user_id = self::factory()->user->create( array( 'user_login' => 'idp-user' ) );
        $user_claim = array(
            'email'              => 'someone@example.com',
            'preferred_username' => 'idp-user ',
        );

        $result = $this->create_linking_wrapper( array( 'identify_with_username' => 1, 'link_unverified_users' => 1 ) )->create_new_user( 'new-subject', $user_claim );

        $this->assertWPError( $result );
        $this->assertSame( 'link-user-mismatch', $result->get_error_code() );
        $this->assertEmpty( get_user_meta( $user_id, 'infomaniak-connect-openid-subject-identity', true ) );
    }

    /**
     * Linking by user name still matches a user name that differs in letter case.
     */
    public function test_link_existing_user_by_username_ignores_letter_case() {
        $user_id = self::factory()->user->create( array( 'user_login' => 'idp-user' ) );
        $user_claim = array(
            'email'              => 'someone@example.com',
            'preferred_username' => 'IDP-User',
        );

        $result = $this->create_linking_wrapper( array( 'identify_with_username' => 1, 'link_unverified_users' => 1 ) )->create_new_user( 'new-subject', $user_claim );

        $this->assertInstanceOf( WP_User::class, $result );
        $this->assertSame( $user_id, $result->ID );
    }

    /**
     * Build a client wrapper with mocked dependencies configured for account linking.
     *
     * @param array<string, mixed> $overrides Per-test setting overrides.
     *
     * @return OpenID_Connect_Infomaniak_Client_Wrapper
     */
    private function create_linking_wrapper( array $overrides = array() ) {
        $settings = array_merge(
            array(
                'endpoint_userinfo'        => '',
                'link_existing_users'      => 1,
                'link_unverified_users'    => 0,
                'identify_with_username'   => 0,
                'create_if_does_not_exist' => 0,
                'identity_key'             => 'sub',
                'nickname_key'             => 'preferred_username',
                'email_format'             => '{email}',
                'displayname_format'       => '',
            ),
            $overrides
        );

        $mock_settings = $this->createMock( 'OpenID_Connect_Infomaniak_Option_Settings' );
        $mock_settings->method( '__get' )->willReturnCallback(
            static function ( $key ) use ( $settings ) {
                return isset( $settings[ $key ] ) ? $settings[ $key ] : null;
            }
        );
        $mock_settings->method( '__isset' )->willReturnCallback(
            static function ( $key ) use ( $settings ) {
                return isset( $settings[ $key ] );
            }
        );

        return new OpenID_Connect_Infomaniak_Client_Wrapper(
            $this->createMock( 'OpenID_Connect_Infomaniak_Client' ),
            $mock_settings,
            $this->createMock( 'OpenID_Connect_Infomaniak_Option_Logger' )
        );
    }
}
