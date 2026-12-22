<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Plugin OIDC/oAuth client class.
 *
 * @package   OpenID_Connect_Infomaniak
 * @category  Authentication
 * @author    Jonathan infomaniak <jonathan@infomaniak.com>
 * @copyright 2025-2030 infomaniak
 * @license   http://www.gnu.org/licenses/gpl-2.0.txt GPL-2.0+
 */

/**
 * OpenID_Connect_Infomaniak_Client class.
 *
 * Plugin OIDC/oAuth client class.
 *
 * @package  OpenID_Connect_Infomaniak
 * @category Authentication
 */
class OpenID_Connect_Infomaniak_Client {

	/**
	 * The OIDC/oAuth client ID.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::client_id
	 *
	 * @var string
	 */
	private $client_id;

	/**
	 * The OIDC/oAuth client secret.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::client_secret
	 *
	 * @var string
	 */
	private $client_secret;

	/**
	 * The OIDC/oAuth scopes.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::scope
	 *
	 * @var string
	 */
	private $scope;

	/**
	 * The OIDC/oAuth authorization endpoint URL.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_login
	 *
	 * @var string
	 */
	private $endpoint_login;

	/**
	 * The OIDC/oAuth User Information endpoint URL.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_userinfo
	 *
	 * @var string
	 */
	private $endpoint_userinfo;

	/**
	 * The OIDC/oAuth token validation endpoint URL.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_token
	 *
	 * @var string
	 */
	private $endpoint_token;

	/**
	 * The login flow "ajax" endpoint URI.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::redirect_uri
	 *
	 * @var string
	 */
	private $redirect_uri;

	/**
	 * The specifically requested authentication contract at the IDP
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::acr_values
	 *
	 * @var string
	 */
	private $acr_values;

	/**
	 * The JWKS endpoint URL for JWT signature verification.
	 *
	 * @var string
	 */
	private $endpoint_jwks;

	/**
	 * The issuer URL for JWT validation.
	 *
	 * @var string
	 */
	private $issuer;

	/**
	 * The JWKS cache TTL in seconds.
	 *
	 * @var int
	 */
	private $jwks_cache_ttl;

	/**
	 * Allow HTTP requests to internal/private network endpoints.
	 *
	 * @var bool
	 */
	private $allow_internal_idp;

	/**
	 * The state time limit. States are only valid for 3 minutes.
	 *
	 * @see OpenID_Connect_Infomaniak_Option_Settings::state_time_limit
	 *
	 * @var int
	 */
	private $state_time_limit = 180;

	/**
	 * Cookie that identifies the browser that started a login.
	 *
	 * @var string
	 */
	const BROWSER_COOKIE = 'infomaniak-connect-openid-browser';

	/**
	 * The logger object instance.
	 *
	 * @var OpenID_Connect_Infomaniak_Option_Logger
	 */
	private $logger;

	/**
	 * Client constructor.
	 *
	 * @param string                               $client_id          @see OpenID_Connect_Infomaniak_Option_Settings::client_id for description.
	 * @param string                               $client_secret      @see OpenID_Connect_Infomaniak_Option_Settings::client_secret for description.
	 * @param string                               $scope              @see OpenID_Connect_Infomaniak_Option_Settings::scope for description.
	 * @param string                               $endpoint_login     @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_login for description.
	 * @param string                               $endpoint_userinfo  @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_userinfo for description.
	 * @param string                               $endpoint_token     @see OpenID_Connect_Infomaniak_Option_Settings::endpoint_token for description.
	 * @param string                               $redirect_uri       @see OpenID_Connect_Infomaniak_Option_Settings::redirect_uri for description.
	 * @param string                               $acr_values         @see OpenID_Connect_Infomaniak_Option_Settings::acr_values for description.
	 * @param string                               $endpoint_jwks      The JWKS endpoint URL for JWT signature verification.
	 * @param string                               $issuer             The expected issuer for JWT validation.
	 * @param int                                  $jwks_cache_ttl     The JWKS cache TTL in seconds.
	 * @param bool                                 $allow_internal_idp Allow internal/private network endpoints.
	 * @param int                                  $state_time_limit   @see OpenID_Connect_Infomaniak_Option_Settings::state_time_limit for description.
	 * @param OpenID_Connect_Infomaniak_Option_Logger $logger             The plugin logging object instance.
	 */
	public function __construct( $client_id, $client_secret, $scope, $endpoint_login, $endpoint_userinfo, $endpoint_token, $redirect_uri, $acr_values, $endpoint_jwks, $issuer, $jwks_cache_ttl, $allow_internal_idp, $state_time_limit, $logger ) {
		$this->client_id = $client_id;
		$this->client_secret = $client_secret;
		$this->scope = $scope;
		$this->endpoint_login = $endpoint_login;
		$this->endpoint_userinfo = $endpoint_userinfo;
		$this->endpoint_token = $endpoint_token;
		$this->redirect_uri = $redirect_uri;
		$this->acr_values = $acr_values;
		$this->endpoint_jwks = $endpoint_jwks;
		$this->issuer = $issuer;
		$this->jwks_cache_ttl = $jwks_cache_ttl;
		$this->allow_internal_idp = $allow_internal_idp;
		$this->state_time_limit = $state_time_limit;
		$this->logger = $logger;
	}

	/**
	 * Make a safe HTTP POST request with optional internal endpoint support.
	 *
	 * By default, uses wp_safe_remote_post() which blocks requests to
	 * internal/private networks (SSRF protection). If allow_internal_idp is
	 * enabled, uses wp_remote_post() to allow connections to localhost and
	 * private network identity providers.
	 *
	 * @param string $url  The URL to request.
	 * @param array  $args Optional. Request arguments.
	 *
	 * @return array|WP_Error Response array or WP_Error on failure.
	 */
	private function http_post( $url, $args = array() ) {
		if ( $this->allow_internal_idp ) {
			return wp_remote_post( $url, $args );
		}
		return wp_safe_remote_post( $url, $args );
	}

	/**
	 * Make a safe HTTP GET request with optional internal endpoint support.
	 *
	 * @param string $url  The URL to request.
	 * @param array  $args Optional. Request arguments.
	 *
	 * @return array|WP_Error Response array or WP_Error on failure.
	 */
	private function http_get( $url, $args = array() ) {
		if ( $this->allow_internal_idp ) {
			return wp_remote_get( $url, $args );
		}
		return wp_safe_remote_get( $url, $args );
	}

	/**
	 * Extract issuer URL from endpoint URL.
	 *
	 * @param string $endpoint_url The full endpoint URL.
	 *
	 * @return string The issuer URL.
	 */
	public function get_issuer_from_endpoint( $endpoint_url ) {
		$parsed = wp_parse_url( $endpoint_url );

		if ( ! $parsed || ! isset( $parsed['scheme'] ) || ! isset( $parsed['host'] ) ) {
			return $endpoint_url;
		}

		$issuer = $parsed['scheme'] . '://' . $parsed['host'];

		if ( isset( $parsed['port'] ) ) {
			$default_ports = array(
				'http' => 80,
				'https' => 443,
			);
			if ( ! isset( $default_ports[ $parsed['scheme'] ] ) || $parsed['port'] != $default_ports[ $parsed['scheme'] ] ) {
				$issuer .= ':' . $parsed['port'];
			}
		}

		return $issuer;
	}

	/**
	 * Provides the configured Redirect URI supplied to the IDP.
	 *
	 * @return string
	 */
	public function get_redirect_uri() {
		return $this->redirect_uri;
	}

	/**
	 * Provide the configured IDP endpoint login URL.
	 *
	 * @return string
	 */
	public function get_endpoint_login_url() {
		return $this->endpoint_login;
	}

	/**
	 * Validate the request for login authentication
	 *
	 * @param array<string> $request The authentication request results.
	 *
	 * @return array<string>|WP_Error
	 */
	public function validate_authentication_request( $request ) {
		// Look for an existing error of some kind.
		if ( isset( $request['error'] ) ) {
			$error_code = sanitize_text_field( $request['error'] );
			$error_message = 'An unknown error occurred.';

			if ( ! empty( $request['error_description'] ) ) {
				$error_message = sprintf(
					'IDP error %s: %s',
					$error_code,
					sanitize_text_field( $request['error_description'] )
				);
			}

			return new WP_Error( $error_code, $error_message, $request );
		}

		// Make sure we have a legitimate authentication code and valid state.
		if ( ! isset( $request['code'] ) ) {
			return new WP_Error( 'no-code', 'No authentication code present in the request.', $request );
		}

		// Check the client request state.
		if ( ! isset( $request['state'] ) ) {
			do_action( 'infomaniak-connect-openid-no-state-provided' );
			return new WP_Error( 'missing-state', __( 'Missing state.', 'infomaniak-connect-openid' ), $request );
		}

		if ( ! $this->check_state( $request['state'] ) ) {
			return new WP_Error( 'invalid-state', __( 'Invalid state.', 'infomaniak-connect-openid' ), $request );
		}

		return $request;
	}

	/**
	 * Get the authorization code from the request
	 *
	 * @param array<string>|WP_Error $request The authentication request results.
	 *
	 * @return string|WP_Error
	 */
	public function get_authentication_code( $request ) {
		if ( ! isset( $request['code'] ) ) {
			return new WP_Error( 'missing-authentication-code', __( 'Missing authentication code.', 'infomaniak-connect-openid' ), $request );
		}

		return $request['code'];
	}

	/**
	 * Using the authorization_code, request an authentication token from the IDP.
	 *
	 * @param string|WP_Error $code          The authorization code.
	 * @param string         $code_verifier Optional. The PKCE code_verifier.
	 *
	 * @return array<mixed>|WP_Error
	 */
	public function request_authentication_token( $code, $code_verifier = '' ) {

		// Add Host header - required for when the openid-connect endpoint is behind a reverse-proxy.
		$parsed_url = wp_parse_url( $this->endpoint_token );
		$host = $parsed_url['host'];

		$request = array(
			'body' => array(
				'code'          => $code,
				'client_id'     => $this->client_id,
				'client_secret' => $this->client_secret,
				'redirect_uri'  => $this->redirect_uri,
				'grant_type'    => 'authorization_code',
				'scope'         => $this->scope,
			),
			'headers' => array( 'Host' => $host ),
		);

		if ( ! empty( $code_verifier ) ) {
			$request['body']['code_verifier'] = $code_verifier;
		}

		if ( ! empty( $this->acr_values ) ) {
			$request['body'] += array( 'acr_values' => $this->acr_values );
		}

		// Allow modifications to the request.
		$request = apply_filters( 'infomaniak-connect-openid-alter-request', $request, 'get-authentication-token' );

		// Call the server and ask for a token.
		$start_time = microtime( true );
		$response   = $this->http_post( $this->endpoint_token, $request );
		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_token, 'request_authentication_token', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'request_authentication_token', __( 'Request for authentication token failed.', 'infomaniak-connect-openid' ) );
		}

		return $response;
	}

	/**
	 * Using the refresh token, request new tokens from the idp
	 *
	 * @param string $refresh_token The refresh token previously obtained from token response.
	 *
	 * @return array|WP_Error
	 */
	public function request_new_tokens( $refresh_token ) {
		$request = array(
			'body' => array(
				'refresh_token' => $refresh_token,
				'client_id'     => $this->client_id,
				'client_secret' => $this->client_secret,
				'grant_type'    => 'refresh_token',
			),
		);

		// Allow modifications to the request.
		$request = apply_filters( 'infomaniak-connect-openid-alter-request', $request, 'refresh-token' );

		// Call the server and ask for new tokens.
		$start_time = microtime( true );
		$response   = $this->http_post( $this->endpoint_token, $request );
		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_token, 'request_new_tokens', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'refresh_token', __( 'Refresh token failed.', 'infomaniak-connect-openid' ) );
		}

		return $response;
	}

	/**
	 * Extract and decode the token body of a token response
	 *
	 * @param array<mixed>|WP_Error $token_result The token response.
	 *
	 * @return array<mixed>|WP_Error|null
	 */
	public function get_token_response( $token_result ) {
		if ( ! isset( $token_result['body'] ) ) {
			return new WP_Error( 'missing-token-body', __( 'Missing token body.', 'infomaniak-connect-openid' ), $token_result );
		}

		// Extract the token response from token.
		$token_response = json_decode( $token_result['body'], true );

		// Check that the token response body was able to be parsed.
		if ( is_null( $token_response ) ) {
			return new WP_Error( 'invalid-token', __( 'Invalid token.', 'infomaniak-connect-openid' ), $token_result );
		}

		if ( isset( $token_response['error'] ) ) {
			$error = $token_response['error'];
			$error_description = $error;
			if ( isset( $token_response['error_description'] ) ) {
				$error_description = $token_response['error_description'];
			}
			return new WP_Error( $error, $error_description, $token_result );
		}

		return $token_response;
	}

	/**
	 * Exchange an access_token for a user_claim from the userinfo endpoint
	 *
	 * @param string $access_token The access token supplied from authentication user claim.
	 *
	 * @return array|WP_Error
	 */
	public function request_userinfo( $access_token ) {
		// Allow modifications to the request.
		$request = apply_filters( 'infomaniak-connect-openid-alter-request', array(), 'get-userinfo' );

		/*
		 * Section 5.3.1 of the spec recommends sending the access token using the authorization header
		 * a filter may or may not have already added headers - make sure they exist then add the token.
		 */
		if ( ! array_key_exists( 'headers', $request ) || ! is_array( $request['headers'] ) ) {
			$request['headers'] = array();
		}

		$request['headers']['Authorization'] = 'Bearer ' . $access_token;

		// Add Host header - required for when the openid-connect endpoint is behind a reverse-proxy.
		$parsed_url = wp_parse_url( $this->endpoint_userinfo );
		$host = $parsed_url['host'];

		if ( ! empty( $parsed_url['port'] ) ) {
			$host .= ":{$parsed_url['port']}";
		}

		$request['headers']['Host'] = $host;

		// Attempt the request including the access token in the query string for backwards compatibility.
		$start_time = microtime( true );
		$response   = $this->http_get( $this->endpoint_userinfo, $request );

		// This endpoint can support GET or POST requests according to spec, but some IDPs only allow one.
		// If the GET request failed to produce valid json, attempt a POST request.
		if ( ! is_wp_error( $response ) && json_decode( $response['body'] ) === null ) {
			$response = $this->http_post( $this->endpoint_userinfo, $request );
		}

		$end_time   = microtime( true );
		$this->logger->log( $this->endpoint_userinfo, 'request_userinfo', $end_time - $start_time );

		if ( is_wp_error( $response ) ) {
			$response->add( 'request_userinfo', __( 'Request for userinfo failed.', 'infomaniak-connect-openid' ) );
		}

		return $response;
	}

	/**
	 * Generate a new state, save it as a transient, and return the state hash.
	 *
	 * Stores a PKCE code_verifier alongside the redirect_to so it can be
	 * retrieved and sent during the token exchange.
	 *
	 * @param string $redirect_to The redirect URL to be used after IDP authentication.
	 *
	 * @return string
	 */
	public function new_state( $redirect_to ) {
		// New state with cryptographically secure random bytes.
		$state = bin2hex( random_bytes( 16 ) );
		$state_value = array(
			$state => array(
				'redirect_to'   => $redirect_to,
				'code_verifier' => $this->generate_code_verifier(),
				'nonce'         => bin2hex( random_bytes( 16 ) ),
			),
		);

		set_transient( 'infomaniak-connect-openid-state--' . $state, $state_value, $this->state_time_limit );

		return $state;
	}

	/**
	 * Generate a cryptographically secure PKCE code_verifier.
	 *
	 * Per RFC 7636, the code_verifier is a high-entropy random string
	 * of 43-128 characters from the unreserved set.
	 *
	 * @return string
	 */
	public function generate_code_verifier() {
		return rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Compute the PKCE code_challenge from a code_verifier using S256.
	 *
	 * @param string $code_verifier The PKCE code_verifier.
	 *
	 * @return string
	 */
	public function generate_code_challenge( $code_verifier ) {
		return rtrim( strtr( base64_encode( hash( 'sha256', $code_verifier, true ) ), '+/', '-_' ), '=' );
	}

	/**
	 * Retrieve the PKCE code_verifier stored with a given state.
	 *
	 * @param string $state The state hash.
	 *
	 * @return string|false The code_verifier or false if not found.
	 */
	public function get_code_verifier( $state ) {
		$state_object = get_transient( 'infomaniak-connect-openid-state--' . $state );

		if ( ! is_array( $state_object ) || ! isset( $state_object[ $state ]['code_verifier'] ) ) {
			return false;
		}

		return $state_object[ $state ]['code_verifier'];
	}

	/**
	 * Retrieve the nonce stored with a given state.
	 *
	 * @param string $state The state hash.
	 *
	 * @return string|false The nonce or false if not found.
	 */
	public function get_nonce( $state ) {
		$state_object = get_transient( 'infomaniak-connect-openid-state--' . $state );

		if ( ! is_array( $state_object ) || ! isset( $state_object[ $state ]['nonce'] ) ) {
			return false;
		}

		return $state_object[ $state ]['nonce'];
	}

	/**
	 * Check the existence of a given state transient.
	 *
	 * @param string $state The state hash to validate.
	 *
	 * @return bool
	 */
	public function check_state( $state ) {

		if ( ! is_string( $state ) || ! preg_match( '/^[a-f0-9]{32}$/', $state ) ) {
			do_action( 'infomaniak-connect-openid-state-not-found', $state );
			return false;
		}

		$state_found = true;

		if ( ! get_option( '_transient_infomaniak-connect-openid-state--' . $state ) ) {
			do_action( 'infomaniak-connect-openid-state-not-found', $state );
			$state_found = false;
		}

		$valid = get_transient( 'infomaniak-connect-openid-state--' . $state );

		if ( ! $valid && $state_found ) {
			do_action( 'infomaniak-connect-openid-state-expired', $state );
		}

		if ( ! $valid ) {
			return false;
		}

		// The state must come back to the browser that started the login, and only once.
		$binding = get_transient( 'infomaniak-connect-openid-state--' . $state . '--browser' );
		$browser_id = $this->get_browser_id();
		$reason = '';
		if ( empty( $binding ) ) {
			$reason = 'State is not linked to a browser.';
		} elseif ( empty( $browser_id ) ) {
			$reason = 'Browser cookie missing from the request.';
		} elseif ( ! hash_equals( $binding, $this->hash_browser_id( $browser_id ) ) ) {
			$reason = 'Browser cookie does not match the state.';
		}

		if ( ! empty( $reason ) ) {
			do_action( 'infomaniak-connect-openid-state-not-found', $state );
			$this->logger->log( $reason, 'invalid-state' );
			return false;
		}

		delete_transient( 'infomaniak-connect-openid-state--' . $state . '--browser' );

		return true;
	}

	/**
	 * Link a state to the browser that started the login.
	 *
	 * @param string $state      The state hash.
	 * @param string $browser_id The browser identifier from the browser cookie.
	 *
	 * @return void
	 */
	public function bind_state( $state, $browser_id ) {
		set_transient( 'infomaniak-connect-openid-state--' . $state . '--browser', $this->hash_browser_id( $browser_id ), $this->state_time_limit );
	}

	/**
	 * Whether a state has already been linked to a browser.
	 *
	 * @param string $state The state hash.
	 *
	 * @return bool
	 */
	public function is_state_bound( $state ) {
		return ! empty( get_transient( 'infomaniak-connect-openid-state--' . $state . '--browser' ) );
	}

	/**
	 * Whether a state is linked to the current browser.
	 *
	 * @param string $state The state hash.
	 *
	 * @return bool
	 */
	public function is_state_bound_to_browser( $state ) {
		$binding = get_transient( 'infomaniak-connect-openid-state--' . $state . '--browser' );
		$browser_id = $this->get_browser_id();

		return ! empty( $binding ) && ! empty( $browser_id ) && hash_equals( $binding, $this->hash_browser_id( $browser_id ) );
	}

	/**
	 * Store the authorization URL for a state that still needs linking to a browser.
	 *
	 * @param string $state The state hash.
	 * @param string $url   The authorization URL.
	 *
	 * @return void
	 */
	public function set_state_url( $state, $url ) {
		set_transient( 'infomaniak-connect-openid-state--' . $state . '--url', $url, $this->state_time_limit );
	}

	/**
	 * Get the authorization URL stored for a state.
	 *
	 * @param string $state The state hash.
	 *
	 * @return string Empty when none is stored.
	 */
	public function get_state_url( $state ) {
		$url = get_transient( 'infomaniak-connect-openid-state--' . $state . '--url' );

		return is_string( $url ) ? $url : '';
	}

	/**
	 * Remove a state and everything stored with it.
	 *
	 * The nonce and PKCE code_verifier are stored inside the state transient itself.
	 *
	 * @param string $state The state hash.
	 *
	 * @return void
	 */
	public function delete_state( $state ) {
		delete_transient( 'infomaniak-connect-openid-state--' . $state );
		delete_transient( 'infomaniak-connect-openid-state--' . $state . '--browser' );
		delete_transient( 'infomaniak-connect-openid-state--' . $state . '--url' );
	}

	/**
	 * Get the browser identifier from the browser cookie.
	 *
	 * @return string Empty when the cookie is missing or malformed.
	 */
	public function get_browser_id() {
		if ( empty( $_COOKIE[ self::BROWSER_COOKIE ] ) || ! is_string( $_COOKIE[ self::BROWSER_COOKIE ] ) ) {
			return '';
		}

		$browser_id = sanitize_text_field( wp_unslash( $_COOKIE[ self::BROWSER_COOKIE ] ) );

		return preg_match( '/^[a-f0-9]{32}$/', $browser_id ) ? $browser_id : '';
	}

	/**
	 * Get the browser identifier, setting the browser cookie if it is missing and headers allow it.
	 *
	 * @return string Empty when there is no cookie and it can no longer be set.
	 */
	public function ensure_browser_id() {
		$browser_id = $this->get_browser_id();
		if ( ! empty( $browser_id ) ) {
			return $browser_id;
		}

		if ( $this->headers_sent() ) {
			return '';
		}

		$browser_id = bin2hex( random_bytes( 16 ) );
		$this->send_browser_cookie( $browser_id );
		$_COOKIE[ self::BROWSER_COOKIE ] = $browser_id;

		return $browser_id;
	}

	/**
	 * Whether response headers have already been sent.
	 *
	 * @return bool
	 */
	protected function headers_sent() {
		return headers_sent();
	}

	/**
	 * Send the browser cookie.
	 *
	 * @param string $browser_id The browser identifier.
	 *
	 * @return void
	 */
	protected function send_browser_cookie( $browser_id ) {
		setcookie(
			self::BROWSER_COOKIE,
			$browser_id,
			array(
				'expires'  => 0,
				'path'     => '/',
				'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * Hash a browser identifier for storage.
	 *
	 * @param string $browser_id The browser identifier.
	 *
	 * @return string
	 */
	private function hash_browser_id( $browser_id ) {
		return wp_hash( $browser_id );
	}

	/**
	 * Get the authorization state from the request
	 *
	 * @param array<string>|WP_Error $request The authentication request results.
	 *
	 * @return string|WP_Error
	 */
	public function get_authentication_state( $request ) {
		if ( ! isset( $request['state'] ) ) {
			return new WP_Error( 'missing-authentication-state', __( 'Missing authentication state.', 'infomaniak-connect-openid' ), $request );
		}

		return $request['state'];
	}

	/**
	 * Ensure that the token meets basic requirements.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return bool|WP_Error
	 */
	public function validate_token_response( $token_response ) {
		/*
		 * Ensure 2 specific items exist with the token response in order
		 * to proceed with confidence:  id_token and token_type == 'Bearer'
		 */
		if ( ! isset( $token_response['id_token'] ) ||
			 ! isset( $token_response['token_type'] ) || strcasecmp( $token_response['token_type'], 'Bearer' )
		) {
			return new WP_Error( 'invalid-token-response', 'Invalid token response', $token_response );
		}

		return true;
	}

	/**
	 * Extract the id_token_claim from the token_response.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return array|WP_Error
	 */
	public function get_id_token_claim( $token_response ) {
		// Validate there is an id_token.
		if ( ! isset( $token_response['id_token'] ) ) {
			return new WP_Error( 'no-identity-token', __( 'No identity token.', 'infomaniak-connect-openid' ), $token_response );
		}

		// Check if JWKS endpoint is configured for JWT signature verification.
		if ( ! empty( $this->endpoint_jwks ) ) {
			// Use configured issuer if provided, otherwise derive from endpoint_login.
			$issuer = ! empty( $this->issuer )
				? $this->issuer
				: $this->get_issuer_from_endpoint( $this->endpoint_login );

			// Use JWT validator for secure signature verification.
			$jwt_validator = new OpenID_Connect_Infomaniak_JWT_Validator(
				$this->endpoint_jwks,
				$this->client_id,
				$issuer,
				$this->jwks_cache_ttl,
				$this->allow_internal_idp,
				$this->logger
			);

			// Validate JWT signature and claims.
			$id_token_claim = $jwt_validator->validate_id_token( $token_response['id_token'] );

			if ( is_wp_error( $id_token_claim ) ) {
				$this->logger->log( $id_token_claim, 'jwt-validation-failed' );
				return $id_token_claim;
			}

			return $id_token_claim;
		}

		$this->logger->log(
			'SECURITY WARNING: JWKS endpoint not configured. Refusing to decode id_token without signature verification.',
			'jwks-not-configured'
		);

		return new WP_Error(
			'jwks-not-configured',
			__( 'JWKS endpoint is not configured. JWT signature verification is required.', 'infomaniak-connect-openid' ),
			$token_response
		);
	}

	/**
	 * Verify and decode an arbitrary JWT (e.g. an aggregated claim JWT)
	 * using JWKS signature verification and issuer validation.
	 *
	 * Unlike get_id_token_claim(), this does not enforce ID token-specific
	 * claims (aud, exp, iat, sub). Refuses to proceed when JWKS is not
	 * configured so unverified tokens are never accepted.
	 *
	 * @param string $jwt The JWT to verify and decode.
	 *
	 * @return array|WP_Error Array of claims if valid, WP_Error on failure.
	 */
	public function verify_and_decode_jwt( $jwt ) {
		if ( empty( $this->endpoint_jwks ) ) {
			$this->logger->log(
				'SECURITY WARNING: JWKS endpoint not configured. Refusing to decode aggregated claim JWT without signature verification.',
				'jwks-not-configured'
			);
			return new WP_Error(
				'jwks-not-configured',
				__( 'JWKS endpoint is not configured. JWT signature verification is required.', 'infomaniak-connect-openid' ),
				$jwt
			);
		}

		$issuer = ! empty( $this->issuer )
			? $this->issuer
			: $this->get_issuer_from_endpoint( $this->endpoint_login );

		$jwt_validator = new OpenID_Connect_Infomaniak_JWT_Validator(
			$this->endpoint_jwks,
			$this->client_id,
			$issuer,
			$this->jwks_cache_ttl,
			$this->allow_internal_idp,
			$this->logger
		);

		$claims = $jwt_validator->verify_and_decode_jwt( $jwt );

		if ( is_wp_error( $claims ) ) {
			$this->logger->log( $claims, 'aggregated-jwt-verification-failed' );
			return $claims;
		}

		return $claims;
	}

	/**
	 * Ensure the id_token_claim contains the required values.
	 *
	 * @param array  $id_token_claim The ID token claim.
	 * @param string $expected_nonce Optional. The expected nonce from the auth request.
	 *
	 * @return bool|WP_Error
	 */
	public function validate_id_token_claim( $id_token_claim, $expected_nonce = '' ) {
		if ( ! is_array( $id_token_claim ) ) {
			return new WP_Error( 'bad-id-token-claim', __( 'Bad ID token claim.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		// Validate the identification data and it's value.
		if ( ! isset( $id_token_claim['sub'] ) || empty( $id_token_claim['sub'] ) ) {
			return new WP_Error( 'no-subject-identity', __( 'No subject identity.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		// Validate expiration claim.
		if ( ! isset( $id_token_claim['exp'] ) ) {
			return new WP_Error( 'missing-exp', __( 'Token missing expiration claim.', 'infomaniak-connect-openid' ), $id_token_claim );
		}
		if ( time() - OpenID_Connect_Infomaniak_JWT_Validator::ALLOWED_CLOCK_SKEW >= (int) $id_token_claim['exp'] ) {
			return new WP_Error( 'token-expired', __( 'Token has expired.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		// Validate issued at claim.
		if ( ! isset( $id_token_claim['iat'] ) ) {
			return new WP_Error( 'missing-iat', __( 'Token missing issued at claim.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		// Validate audience claim matches client_id (can be string or array).
		if ( ! isset( $id_token_claim['aud'] ) ) {
			return new WP_Error( 'missing-aud', __( 'Token missing audience claim.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		$aud = $id_token_claim['aud'];
		$audience_valid = false;

		if ( is_array( $aud ) ) {
			$audience_valid = in_array( $this->client_id, $aud, true );
		} elseif ( is_string( $aud ) ) {
			$audience_valid = ( $aud === $this->client_id );
		}

		if ( ! $audience_valid ) {
			return new WP_Error( 'invalid-aud', __( 'Token audience does not match client.', 'infomaniak-connect-openid' ), $id_token_claim );
		}

		// Validate issuer claim if configured or endpoint_login is available.
		$expected_issuer = ! empty( $this->issuer )
			? $this->issuer
			: ( ! empty( $this->endpoint_login ) ? $this->get_issuer_from_endpoint( $this->endpoint_login ) : '' );

		if ( ! empty( $expected_issuer ) ) {
			if ( ! isset( $id_token_claim['iss'] ) ) {
				return new WP_Error( 'missing-iss', __( 'Token missing issuer claim.', 'infomaniak-connect-openid' ), $id_token_claim );
			}

			if ( rtrim( $id_token_claim['iss'], '/' ) !== rtrim( $expected_issuer, '/' ) ) {
				$this->logger->log(
					sprintf(
						'Issuer mismatch - Expected: "%s", Received: "%s".',
						$expected_issuer,
						$id_token_claim['iss']
					),
					'issuer-mismatch'
				);
				return new WP_Error(
					'invalid-iss',
					__( 'Token issuer does not match expected issuer.', 'infomaniak-connect-openid' ),
					$id_token_claim
				);
			}
		}

		// Validate nonce when one was sent in the auth request.
		if ( ! empty( $expected_nonce ) ) {
			if ( ! isset( $id_token_claim['nonce'] ) ) {
				return new WP_Error( 'missing-nonce', __( 'Token missing nonce claim.', 'infomaniak-connect-openid' ), $id_token_claim );
			}

			if ( $id_token_claim['nonce'] !== $expected_nonce ) {
				return new WP_Error( 'invalid-nonce', __( 'Token nonce does not match expected value.', 'infomaniak-connect-openid' ), $id_token_claim );
			}
		}

		// Validate acr values when the option is set in the configuration.
		if ( ! empty( $this->acr_values ) && isset( $id_token_claim['acr'] ) ) {
			if ( $this->acr_values != $id_token_claim['acr'] ) {
				return new WP_Error( 'no-match-acr', __( 'No matching acr values.', 'infomaniak-connect-openid' ), $id_token_claim );
			}
		}

		return true;
	}

	/**
	 * Attempt to exchange the access_token for a user_claim.
	 *
	 * @param array $token_response The token response.
	 *
	 * @return array|WP_Error|null
	 */
	public function get_user_claim( $token_response ) {
		// Send a userinfo request to get user claim.
		$user_claim_result = $this->request_userinfo( $token_response['access_token'] );

		// Make sure we didn't get an error, and that the response body exists.
		if ( is_wp_error( $user_claim_result ) || ! isset( $user_claim_result['body'] ) ) {
			return new WP_Error( 'bad-claim', __( 'Bad user claim.', 'infomaniak-connect-openid' ), $user_claim_result );
		}

		$user_claim = json_decode( $user_claim_result['body'], true );

		return $user_claim;
	}

	/**
	 * Make sure the user_claim has all required values, and that the subject
	 * identity matches of the id_token matches that of the user_claim.
	 *
	 * @param array $user_claim     The authenticated user claim.
	 * @param array $id_token_claim The ID token claim.
	 *
	 * @return bool|WP_Error
	 */
	public function validate_user_claim( $user_claim, $id_token_claim ) {
		// Validate the user claim.
		if ( ! is_array( $user_claim ) ) {
			return new WP_Error( 'invalid-user-claim', __( 'Invalid user claim.', 'infomaniak-connect-openid' ), $user_claim );
		}

		// Allow for errors from the IDP.
		if ( isset( $user_claim['error'] ) ) {
			$message = __( 'Error from the IDP.', 'infomaniak-connect-openid' );
			if ( ! empty( $user_claim['error_description'] ) ) {
				$message = $user_claim['error_description'];
			}
			return new WP_Error( 'invalid-user-claim-' . $user_claim['error'], $message, $user_claim );
		}

		// Make sure the id_token sub equals the user_claim sub, according to spec.
		// Claims are cast to strings so numeric and string representations compare equal.
		if ( strval( $id_token_claim['sub'] ) !== strval( $user_claim['sub'] ) ) {
			return new WP_Error( 'incorrect-user-claim', __( 'Incorrect user claim.', 'infomaniak-connect-openid' ), func_get_args() );
		}

		// Allow for other plugins to alter the login success.
		$login_user = apply_filters( 'infomaniak-connect-openid-user-login-test', true, $user_claim );

		if ( ! $login_user ) {
			return new WP_Error( 'unauthorized', __( 'Unauthorized access.', 'infomaniak-connect-openid' ), $login_user );
		}

		return true;
	}

	/**
	 * Retrieve the subject identity from the id_token.
	 *
	 * @param array $id_token_claim The ID token claim.
	 *
	 * @return mixed
	 */
	public function get_subject_identity( $id_token_claim ) {
		return $id_token_claim['sub'];
	}
}
