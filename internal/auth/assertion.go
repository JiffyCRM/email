// Package auth provides authentication and authorization for the Email
// service gRPC server. It extracts and validates the x-user-id metadata
// and, when configured, verifies Ed25519-signed user identity assertions
// from the UI service.
package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const AssertionMetadataKey = "x-ui-assertion"

const issuer = "jiffycrm-ui"
const audience = "jiffycrm-email"
const maxLifetimeSeconds = 300
const clockSkewSeconds = 30

// AssertionVerifier verifies Ed25519-signed user identity assertions from
// the UI service.
type AssertionVerifier struct {
	publicKey ed25519.PublicKey
	log       *slog.Logger
}

// NewAssertionVerifier creates an AssertionVerifier from a Base64-encoded
// raw 32-byte Ed25519 public key.
func NewAssertionVerifier(publicKeyB64 string, log *slog.Logger) (*AssertionVerifier, error) {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKeyB64))
	if err != nil {
		return nil, fmt.Errorf("UI_ASSERTION_PUBLIC_KEY must be standard Base64-encoded: %w", err)
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("UI_ASSERTION_PUBLIC_KEY must decode to exactly 32 bytes (Ed25519 public key), got %d", len(decoded))
	}

	return &AssertionVerifier{
		publicKey: ed25519.PublicKey(decoded),
		log:       log,
	}, nil
}

// VerifyAndExtractUserID verifies a compact JWS assertion and returns the
// authenticated user ID (sub claim).
func (v *AssertionVerifier) VerifyAndExtractUserID(jws string) (uuid.UUID, error) {
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Parse header
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid,omitempty"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}
	if header.Alg != "EdDSA" {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}
	if header.Typ != "JWT" {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}
	if header.Kid != "" {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Parse payload
	var payload struct {
		Sub string `json:"sub"`
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Jti string `json:"jti"`
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Verify signature over original encoded header.payload bytes
	signingInput := []byte(parts[0] + "." + parts[1])
	if !ed25519.Verify(v.publicKey, signingInput, signature) {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Validate issuer
	if payload.Iss != issuer {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Validate audience
	if payload.Aud != audience {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Validate subject is a valid UUID
	sub, err := uuid.Parse(payload.Sub)
	if err != nil {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	// Validate timestamps
	now := time.Now().Unix()
	if payload.Iat > now+clockSkewSeconds {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}
	if payload.Exp <= now-clockSkewSeconds {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}
	if payload.Exp-payload.Iat > maxLifetimeSeconds {
		return uuid.Nil, status.Error(codes.Unauthenticated, "invalid assertion")
	}

	return sub, nil
}

// UnaryServerInterceptor wraps the existing x-user-id interceptor with
// assertion verification. It must be chained after the existing
// x-user-id validation so that the x-user-id is already in context.
func AssertionInterceptor(verifier *AssertionVerifier) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		// Skip health check
		if strings.HasPrefix(info.FullMethod, healthMethodPrefix) {
			return handler(ctx, req)
		}

		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "metadata is required")
		}

		assertionVals := md.Get(AssertionMetadataKey)
		if len(assertionVals) != 1 || strings.TrimSpace(assertionVals[0]) == "" {
			return nil, status.Error(codes.Unauthenticated, "x-ui-assertion metadata is required")
		}
		assertion := strings.TrimSpace(assertionVals[0])

		userIDVals := md.Get(MetadataKey)
		if len(userIDVals) != 1 || strings.TrimSpace(userIDVals[0]) == "" {
			return nil, status.Error(codes.Unauthenticated, "x-user-id metadata is required")
		}
		userIDStr := strings.TrimSpace(userIDVals[0])

		userID, err := verifier.VerifyAndExtractUserID(assertion)
		if err != nil {
			return nil, err
		}

		// Verify the assertion subject matches x-user-id
		if userID.String() != userIDStr {
			return nil, status.Error(codes.Unauthenticated, "assertion subject does not match x-user-id")
		}

		return handler(NewContextWithUserID(ctx, userID), req)
	}
}
