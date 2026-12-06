#!/bin/bash
set -euo pipefail

# Cross-runtime interoperability test for Ed25519-signed user assertions.
#
# This script exercises the actual production signer (Node.js) and verifier
# (Go) implemented in this task.
#
# Steps:
#   1. Generate an ephemeral Ed25519 key pair in a temporary directory.
#   2. Convert the private key to Base64-encoded PKCS#8 PEM (UI format).
#   3. Convert the public key to Base64-encoded raw 32 bytes (Email format).
#   4. Run the actual Node.js signer (ui/lib/email-signer.ts) to generate an
#      assertion.
#   5. Pass that exact assertion to the actual Go verifier
#      (email/internal/auth/assertion.go).
#   6. Confirm valid assertion acceptance.
#   7. Tamper a claim and confirm rejection.
#   8. Sign with a different key and confirm rejection.
#   9. Clean up temporary files with trap.
#
# No production secrets or Infisical are used.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UI_DIR="${SCRIPT_DIR}/../../ui"
EMAIL_DIR="${SCRIPT_DIR}/.."
TMP_DIR="$(mktemp -d)"

# Unique temp file paths created by this script only
TEMP_SIGN_RUNNER=""
TEMP_VERIFY_TEST=""
TRACK_TEMP_SIGN_RUNNER=false
TRACK_TEMP_VERIFY_TEST=false

cleanup() {
    rm -rf "${TMP_DIR}"
    if [ "${TRACK_TEMP_SIGN_RUNNER}" = "true" ] && [ -n "${TEMP_SIGN_RUNNER}" ] && [ -f "${TEMP_SIGN_RUNNER}" ]; then
        rm -f "${TEMP_SIGN_RUNNER}"
    fi
    if [ "${TRACK_TEMP_VERIFY_TEST}" = "true" ] && [ -n "${TEMP_VERIFY_TEST}" ] && [ -f "${TEMP_VERIFY_TEST}" ]; then
        rm -f "${TEMP_VERIFY_TEST}"
    fi
}
trap cleanup EXIT

echo "=== Cross-Runtime Interoperability Test ==="
echo ""

# ============================================================================
# Step 1: Generate test key pair
# ============================================================================
echo "[1/6] Generating test Ed25519 key pair..."
openssl genpkey -algorithm ED25519 -out "${TMP_DIR}/private_key.pem" 2>/dev/null
openssl pkey -in "${TMP_DIR}/private_key.pem" -pubin -outform DER 2>/dev/null | tail -c 32 > "${TMP_DIR}/public_key.raw"

PUBLIC_KEY_SIZE=$(wc -c < "${TMP_DIR}/public_key.raw")
if [ "${PUBLIC_KEY_SIZE}" -ne 32 ]; then
    echo "ERROR: Public key is ${PUBLIC_KEY_SIZE} bytes, expected 32"
    exit 1
fi
echo "  Private key: PEM PKCS#8"
echo "  Public key:  ${PUBLIC_KEY_SIZE} raw bytes (Ed25519)"

# ============================================================================
# Step 2: Convert keys to environment variable formats
# ============================================================================
echo "[2/6] Converting keys to environment variable formats..."

# UI expects Base64-encoded PKCS#8 PEM private key
UI_PRIVATE_KEY_B64=$(base64 -w 0 "${TMP_DIR}/private_key.pem")

# Email expects Base64-encoded raw 32-byte public key
EMAIL_PUBLIC_KEY_B64=$(base64 -w 0 "${TMP_DIR}/public_key.raw")

echo "  UI_PRIVATE_KEY_B64 length: ${#UI_PRIVATE_KEY_B64}"
echo "  EMAIL_PUBLIC_KEY_B64 length: ${#EMAIL_PUBLIC_KEY_B64}"

# ============================================================================
# Step 3: Run Node.js signer to generate assertion
# ============================================================================
echo "[3/6] Node.js signing test assertion..."

ASSERTION_JWS="${TMP_DIR}/test_assertion.jws"
TEST_USER_ID="a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"

# Create a temporary runner script in the UI directory so tsx can resolve
# the relative import of ./lib/email-signer.
TEMP_SIGN_RUNNER=$(mktemp "${UI_DIR}/lib/_temp_sign_runner.XXXXXX.ts")
TRACK_TEMP_SIGN_RUNNER=true

cat > "${TEMP_SIGN_RUNNER}" << 'EOF'
import { createEmailSigner } from './email-signer';
const signer = createEmailSigner();
const jws = signer.sign(process.env.TEST_USER_ID);
console.log(jws);
EOF

export UI_EMAIL_SIGNING_PRIVATE_KEY="${UI_PRIVATE_KEY_B64}"
export TEST_USER_ID="${TEST_USER_ID}"
"${UI_DIR}/node_modules/.bin/tsx" "${TEMP_SIGN_RUNNER}" > "${ASSERTION_JWS}"

rm -f "${TEMP_SIGN_RUNNER}"
TRACK_TEMP_SIGN_RUNNER=false

ASSERTION=$(cat "${ASSERTION_JWS}")
echo "  Assertion: ${ASSERTION:0:60}..."

# ============================================================================
# Step 4: Go verifies the assertion using the production verifier
# ============================================================================
echo "[4/6] Go verifying assertion..."

# Create a temporary Go test file in the email internal/auth package that
# calls the production AssertionVerifier.VerifyAndExtractUserID.
TEMP_VERIFY_TEST=$(mktemp "${EMAIL_DIR}/internal/auth/verify_tmp_test.XXXXXX.go")
TRACK_TEMP_VERIFY_TEST=true

cat > "${TEMP_VERIFY_TEST}" << 'GOEOF'
package auth

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"log/slog"
)

func TestTempVerifyAssertion(t *testing.T) {
	jws := os.Getenv("TEST_JWS")
	pubKeyB64 := os.Getenv("TEST_PUB_KEY_B64")

	require.NotEmpty(t, jws, "TEST_JWS environment variable is required")
	require.NotEmpty(t, pubKeyB64, "TEST_PUB_KEY_B64 environment variable is required")

	verifier, err := NewAssertionVerifier(pubKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	_, err = verifier.VerifyAndExtractUserID(jws)
	require.NoError(t, err)

	t.Log("PASS: Assertion verified successfully")
}

func TestTempVerifyNegative(t *testing.T) {
	jws := os.Getenv("TEST_JWS")
	pubKeyB64 := os.Getenv("TEST_PUB_KEY_B64")

	require.NotEmpty(t, jws, "TEST_JWS environment variable is required")
	require.NotEmpty(t, pubKeyB64, "TEST_PUB_KEY_B64 environment variable is required")

	verifier, err := NewAssertionVerifier(pubKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	_, err = verifier.VerifyAndExtractUserID(jws)
	require.Error(t, err)

	code := status.Code(err)
	require.Equal(t, codes.Unauthenticated, code)

	t.Log("PASS: Assertion correctly rejected")
}
GOEOF

export UI_PRIVATE_KEY_B64="${UI_PRIVATE_KEY_B64}"
export TEST_JWS="${ASSERTION}"
export TEST_PUB_KEY_B64="${EMAIL_PUBLIC_KEY_B64}"
cd "${EMAIL_DIR}" && go test ./internal/auth/ -run TestTempVerifyAssertion -v 2>&1

# ============================================================================
# Step 5: Tampered assertion must be rejected
# ============================================================================
echo "[5/6] Testing tampered assertion rejection..."

# Tamper: flip one byte in the payload segment
TAMPERED_JWS="${TMP_DIR}/tampered.jws"
python3 -c "
import sys, base64
jws = open('${ASSERTION_JWS}').read().strip()
parts = jws.split('.')
payload = bytearray(base64.urlsafe_b64decode(parts[1] + '=='))
payload[0] ^= 0x01
parts[1] = base64.urlsafe_b64encode(bytes(payload)).rstrip(b'=').decode()
print('.'.join(parts))
" > "${TAMPERED_JWS}"

export TEST_JWS="$(cat "${TAMPERED_JWS}")"
export TEST_PUB_KEY_B64="${EMAIL_PUBLIC_KEY_B64}"
cd "${EMAIL_DIR}" && go test ./internal/auth/ -run TestTempVerifyNegative > /dev/null 2>&1 && {
    echo "  PASS: Tampered assertion correctly rejected"
} || {
    echo "FAIL: Tampered assertion was accepted (should have been rejected)"
    exit 1
}

# ============================================================================
# Step 6: Different key assertion must be rejected
# ============================================================================
echo "[6/6] Testing different-key assertion rejection..."

DIFFERENT_KEY_PEM="${TMP_DIR}/different_private_key.pem"
DIFFERENT_KEY_RAW="${TMP_DIR}/different_public_key.raw"
openssl genpkey -algorithm ED25519 -out "${DIFFERENT_KEY_PEM}" 2>/dev/null

DIFFERENT_JWS="${TMP_DIR}/different_key.jws"
UI_PRIVATE_KEY_B64_DIFF=$(base64 -w 0 "${DIFFERENT_KEY_PEM}")

# Reuse the existing temp signer runner for the different-key test
cat > "${TEMP_SIGN_RUNNER}" << 'EOF'
import { createEmailSigner } from './email-signer';
const signer = createEmailSigner();
const jws = signer.sign(process.env.TEST_USER_ID);
console.log(jws);
EOF

TRACK_TEMP_SIGN_RUNNER=true

export UI_EMAIL_SIGNING_PRIVATE_KEY="${UI_PRIVATE_KEY_B64_DIFF}"
export TEST_USER_ID="${TEST_USER_ID}"
"${UI_DIR}/node_modules/.bin/tsx" "${TEMP_SIGN_RUNNER}" > "${DIFFERENT_JWS}"

export TEST_JWS="$(cat "${DIFFERENT_JWS}")"
export TEST_PUB_KEY_B64="${EMAIL_PUBLIC_KEY_B64}"
cd "${EMAIL_DIR}" && go test ./internal/auth/ -run TestTempVerifyNegative > /dev/null 2>&1 && {
    echo "  PASS: Different-key assertion correctly rejected"
} || {
    echo "FAIL: Different-key assertion was accepted (should have been rejected)"
    exit 1
}

echo ""
echo "========================================"
echo "All cross-runtime interoperability tests PASSED"
echo "========================================"