#!/usr/bin/env bash
#
# Inspect the claims Infomaniak Auth actually returns in the ID token and the
# userinfo response. Used to confirm whether `email_verified` is present in
# the ID token, which decides if the 1.0.6 account-linking hardening keeps
# working with the plugin's default configuration (endpoint_userinfo empty,
# claims read from the ID token only).
#
# Usage: bin/inspect-id-token.sh
# Requires: curl, python3. You need an OAuth2/OIDC application from the
# Infomaniak manager (https://manager.infomaniak.com/v3/ng/profile/user/applications/list)
# whose redirect URL matches the one you enter below. The redirect target does
# not need to be a running server: after logging in, copy the final URL from
# the browser address bar and paste it back when asked.

set -euo pipefail

AUTH_BASE="https://login.infomaniak.com"
SCOPE="openid email profile"   # plugin default scope

read -rp "Client ID: " CLIENT_ID
read -rsp "Client secret: " CLIENT_SECRET; echo
read -rp "Redirect URI (must match the application config, e.g. http://localhost:9999/callback): " REDIRECT_URI

# PKCE S256, mirroring openid-connect-infomaniak-client.php
VERIFIER=$(head -c 48 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n')
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=\n')
STATE=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')

AUTH_URL=$(printf '%s/authorize?response_type=code&scope=%s&client_id=%s&state=%s&redirect_uri=%s&code_challenge=%s&code_challenge_method=S256' \
	"$AUTH_BASE" \
	"$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$SCOPE")" \
	"$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$CLIENT_ID")" \
	"$STATE" \
	"$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$REDIRECT_URI")" \
	"$CHALLENGE")

echo
echo "Opening the authorization page. Log in with a test Infomaniak account."
echo "After the redirect, copy the FULL URL from the address bar"
echo "(it starts with your redirect URI and contains ?code=...)."
echo
echo "  $AUTH_URL"
echo
open "$AUTH_URL" 2>/dev/null || true

read -rp "Paste the redirected URL here: " REDIRECTED_URL
CODE=$(python3 -c "import urllib.parse,sys;q=urllib.parse.urlparse(sys.argv[1]);print(urllib.parse.parse_qs(q.query).get('code',[''])[0])" "$REDIRECTED_URL")
RETURNED_STATE=$(python3 -c "import urllib.parse,sys;q=urllib.parse.urlparse(sys.argv[1]);print(urllib.parse.parse_qs(q.query).get('state',[''])[0])" "$REDIRECTED_URL")

if [ -z "$CODE" ]; then
	echo "ERROR: no authorization code found in the pasted URL." >&2
	exit 1
fi
if [ "$RETURNED_STATE" != "$STATE" ]; then
	echo "ERROR: state mismatch — aborting." >&2
	exit 1
fi

echo
echo "Exchanging the code at the token endpoint..."
TOKEN_RESPONSE=$(curl -sS -X POST "$AUTH_BASE/token" \
	-H 'Content-Type: application/x-www-form-urlencoded' \
	--data-urlencode "grant_type=authorization_code" \
	--data-urlencode "code=$CODE" \
	--data-urlencode "client_id=$CLIENT_ID" \
	--data-urlencode "client_secret=$CLIENT_SECRET" \
	--data-urlencode "redirect_uri=$REDIRECT_URI" \
	--data-urlencode "code_verifier=$VERIFIER")

if printf '%s' "$TOKEN_RESPONSE" | grep -q '"error"'; then
	echo "ERROR from token endpoint:" >&2
	printf '%s\n' "$TOKEN_RESPONSE" >&2
	exit 1
fi

ID_TOKEN=$(printf '%s' "$TOKEN_RESPONSE" | python3 -c "import json,sys;print(json.load(sys.stdin).get('id_token',''))")
ACCESS_TOKEN=$(printf '%s' "$TOKEN_RESPONSE" | python3 -c "import json,sys;print(json.load(sys.stdin).get('access_token',''))")

python3 - "$ID_TOKEN" <<'PY'
import base64, json, sys

token = sys.argv[1]
payload = token.split('.')[1] if token.count('.') >= 2 else ''
payload += '=' * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload)) if payload else {}

print()
print("=== ID TOKEN claims (plugin default reads these) ===")
for key in ("iss", "sub", "email", "email_verified"):
	if key in claims:
		print(f"  {key}: {claims[key]!r}")
	else:
		print(f"  {key}: ABSENT")

required = ("email" in claims, "email_verified" in claims)
print()
print(f"  email present in ID token:          {required[0]}")
print(f"  email_verified present in ID token: {required[1]}")
if required[1]:
	print(f"  email_verified value:               {claims['email_verified']!r}")
PY

if [ -n "$ACCESS_TOKEN" ]; then
	echo
	echo "=== USERINFO response (used only when endpoint_userinfo is configured) ==="
	USERINFO=$(curl -sS "$AUTH_BASE/oauth2/userinfo" -H "Authorization: Bearer $ACCESS_TOKEN")
	printf '%s' "$USERINFO" | python3 -c "
import json, sys
claims = json.load(sys.stdin)
for key in ('sub', 'email', 'email_verified'):
    print(f'  {key}: {claims[key]!r}' if key in claims else f'  {key}: ABSENT')
"
fi

echo
echo "=== Verdict for the 1.0.6 linking hardening ==="
echo "Plugin default (endpoint_userinfo empty) relies on the ID token only:"
echo "  - ID token has email_verified=true  -> linking keeps working, no migration needed"
echo "  - ID token lacks email_verified     -> existing installs need the upgrade shim"
echo "                                         (auto-enable link_unverified_users + notice),"
echo "                                         or the plugin default must switch to userinfo"
