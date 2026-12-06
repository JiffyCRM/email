package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"log/slog"
)

// generateTestKeyPair creates a test Ed25519 key pair.
func generateTestKeyPair() (publicKeyB64 string, privateKeyPem string) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	publicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	// Return PEM-encoded private key for completeness (not used in verifier tests)
	_ = priv
	return
}

// signTestAssertion creates a signed JWS assertion using the given private key.
func signTestAssertion(privateKey ed25519.PrivateKey, sub string) string {
	now := time.Now().Unix()
	header := map[string]string{"alg": "EdDSA", "typ": "JWT"}
	payload := map[string]interface{}{
		"sub": sub,
		"iss": issuer,
		"aud": audience,
		"iat": now,
		"exp": now + 300,
		"jti": "test-jti-" + uuid.New().String(),
	}
	headerBytes, _ := json.Marshal(header)
	payloadBytes, _ := json.Marshal(payload)
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := headerB64 + "." + payloadB64
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(signature)
	return headerB64 + "." + payloadB64 + "." + sigB64
}

func TestVerifierValidAssertion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	jws := signTestAssertion(priv, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")

	sub, err := verifier.VerifyAndExtractUserID(jws)
	require.NoError(t, err)
	require.Equal(t, uuid.MustParse("a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11"), sub)
}

func TestVerifierInvalidSignature(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	// Sign with a different key
	_, priv2, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	jws := signTestAssertion(priv2, "test-user-12345678-1234-1234-1234-123456789012")

	_, err = verifier.VerifyAndExtractUserID(jws)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierWrongIssuer(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	jws := signTestAssertion(priv, "test-user-12345678-1234-1234-1234-123456789012")
	tamperedParts := splitJWS(t, jws)
	tamperedPayload := decodePayload(t, tamperedParts[1])
	tamperedPayload["iss"] = "wrong-issuer"
	tamperedParts[1] = base64.RawURLEncoding.EncodeToString(mustMarshalJSON(t, tamperedPayload))
	tamperedJWS := tamperedParts[0] + "." + tamperedParts[1] + "." + tamperedParts[2]

	_, err = verifier.VerifyAndExtractUserID(tamperedJWS)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierWrongAudience(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	jws := signTestAssertion(priv, "test-user-12345678-1234-1234-1234-123456789012")
	tamperedParts := splitJWS(t, jws)
	tamperedPayload := decodePayload(t, tamperedParts[1])
	tamperedPayload["aud"] = "wrong-audience"
	tamperedParts[1] = base64.RawURLEncoding.EncodeToString(mustMarshalJSON(t, tamperedPayload))
	tamperedJWS := tamperedParts[0] + "." + tamperedParts[1] + "." + tamperedParts[2]

	_, err = verifier.VerifyAndExtractUserID(tamperedJWS)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierMissingClaims(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	// Missing sub
	jws := signTestAssertion(priv, "test-user-12345678-1234-1234-1234-123456789012")
	tamperedParts := splitJWS(t, jws)
	tamperedPayload := decodePayload(t, tamperedParts[1])
	delete(tamperedPayload, "sub")
	tamperedParts[1] = base64.RawURLEncoding.EncodeToString(mustMarshalJSON(t, tamperedPayload))
	tamperedJWS := tamperedParts[0] + "." + tamperedParts[1] + "." + tamperedParts[2]

	_, err = verifier.VerifyAndExtractUserID(tamperedJWS)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierInvalidUUID(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	jws := signTestAssertion(priv, "not-a-uuid")
	_, err = verifier.VerifyAndExtractUserID(jws)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierExpiredAssertion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	now := time.Now().Unix()
	payload := map[string]interface{}{
		"sub": "test-user-12345678-1234-1234-1234-123456789012",
		"iss": issuer,
		"aud": audience,
		"iat": now - 600, // 10 minutes ago
		"exp": now - 300, // 5 minutes ago (expired)
		"jti": "test-jti-expired",
	}
	headerBytes, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	payloadBytes, _ := json.Marshal(payload)
	headerB64 := base64.RawURLEncoding.EncodeToString(headerBytes)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)
	signingInput := headerB64 + "." + payloadB64
	signature := ed25519.Sign(priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(signature)
	expiredJWS := headerB64 + "." + payloadB64 + "." + sigB64

	_, err = verifier.VerifyAndExtractUserID(expiredJWS)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierMissingAssertion(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	_, err = verifier.VerifyAndExtractUserID("")
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierMissingXUserID(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	jws := signTestAssertion(priv, "test-user-12345678-1234-1234-1234-123456789012")

	md := metadata.New(map[string]string{
		"x-ui-assertion": jws,
		// No x-user-id
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	interceptor := AssertionInterceptor(verifier)
	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/Test"}

	_, err = interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierSubjectMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	// Assertion signed with subject A
	jws := signTestAssertion(priv, "a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11")
	// But x-user-id says user B
	md := metadata.New(map[string]string{
		"x-ui-assertion": jws,
		"x-user-id":      "b1ebcd99-9c0b-4ef8-bb6d-6bb9bd380a22",
	})
	ctx := metadata.NewIncomingContext(context.Background(), md)

	interceptor := AssertionInterceptor(verifier)
	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/email.v1.EmailService/Test"}

	_, err = interceptor(ctx, "req", info, handler)
	require.Error(t, err)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
}

func TestVerifierHealthCheckExempt(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)

	publicKeyB64 := base64.StdEncoding.EncodeToString(pub)
	verifier, err := NewAssertionVerifier(publicKeyB64, slog.New(slog.NewTextHandler(nil, nil)))
	require.NoError(t, err)

	interceptor := AssertionInterceptor(verifier)
	handler := func(ctx context.Context, req any) (any, error) {
		return "ok", nil
	}
	info := &grpc.UnaryServerInfo{FullMethod: "/grpc.health.v1.Health/Check"}

	ctx := context.Background()
	_, err = interceptor(ctx, "req", info, handler)
	require.NoError(t, err)
}

func splitJWS(t *testing.T, jws string) []string {
	parts := strings.Split(jws, ".")
	require.Equal(t, 3, len(parts), "JWS must have three segments")
	return parts
}

func decodePayload(t *testing.T, b64 string) map[string]interface{} {
	decoded, err := base64.RawURLEncoding.DecodeString(b64)
	require.NoError(t, err)
	var payload map[string]interface{}
	require.NoError(t, json.Unmarshal(decoded, &payload))
	return payload
}

func mustMarshalJSON(t *testing.T, v interface{}) []byte {
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}
