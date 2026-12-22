=== Infomaniak Connect for OpenID ===
Tags: oauth, openid, infomaniak
Tested up to: 7.2
Stable tag: 1.0.7
License: GPLv2 or later

The Infomaniak Connect for OpenID plugin allows easy integration of OAuth2 authentication with Infomaniak into your WordPress site. With this plugin, users can log into your WordPress site using their Infomaniak credentials, which simplifies the authentication process and enhances security.

== Changelog ==

= 1.0.7 =

* Security: Bind the OAuth state to the browser that started the login, preventing login cross-site request forgery (port of upstream OpenID Connect Generic 3.11.4, WPSEC-2026-3299)
* Reliability: Keep the last JWKS keys working when the identity provider's JWKS endpoint fails, with retry backoff (port of upstream 3.12.x)
* Reliability: Refetch the JWKS when a token's key ID is unknown, so signing-key rotation no longer causes failed logins until the cache expires
* Reliability: JWKS responses without a usable signing key are never cached, and malformed key entries fail cleanly instead of raising a PHP fatal error
* Security: Reject RSA signing keys weaker than 2048 bits, reject tokens with future iat/nbf claims, and allow 60 seconds of clock skew
* CI: Run the test matrix on pull requests and verify PHP 8.0

= 1.0.6 =

* Security: Harden account linking — an existing user is only linked when the IDP confirms the email address is verified, or when the new "Link Users Without Verified Email" setting is enabled
* Security: Verify the stored subject identity exactly matches the ID token sub claim before login, preventing authentication bypass through case- or accent-insensitive database matching
* Security: Never link a user that is already linked to a different IDP identity
* Security: Compare claimed and stored email/username with locale-independent ASCII case folding to reject database collation look-alike matches
* Feat: Add "Link Users Without Verified Email" setting (default off) and OIDC_LINK_UNVERIFIED_USERS constant
* Fix: Compare sub claims as strings in validate_user_claim
* Update tested WordPress version to 7.2

= 1.0.5 =

* Security: Strip access and refresh tokens from user meta, storing id_token only
* Security: Prevent open redirect after OIDC authentication by using wp_safe_redirect
* Security: Sanitize $_GET input at the authentication entry point
* Fix: Address PR review findings for JWT and PKCE code
* Feat: Add PKCE and nonce support to the OIDC authentication flow
* Fix: Verify aggregated claim JWTs using JWKS
* Fix: Refuse empty endpoint_jwks configuration
* Docs: Update token-response meta docblock to reflect id_token-only storage

= 1.0.4 =

* Security: Add JWT signature verification via JWKS endpoint
* Security: Validate ID token claims (expiration, audience, issuer, issued-at)
* Security: Fix open redirect vulnerability via redirect cookie
* Security: Restrict SSL verification bypass to local development environments only
* Security: Add SSRF protection using wp_safe_remote_post/wp_safe_remote_get
* Security: Use cryptographically secure random_bytes for state generation
* Security: Sanitize IDP error codes and descriptions
* Security: Add esc_url_raw sanitization on authentication URL after filter
* Add JWKS endpoint and issuer configuration for Infomaniak IDP
