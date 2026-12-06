package oauth

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// testKey is a fixed 32-byte key for deterministic unit tests.
var testKey = []byte{
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
	0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
	0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
}

var testOrgID = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
var testMailboxID = uuid.MustParse("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
var testOtherOrgID = uuid.MustParse("6ba7b812-9dad-11d1-80b4-00c04fd430c8")
var testOtherMailboxID = uuid.MustParse("6ba7b813-9dad-11d1-80b4-00c04fd430c8")

func TestEncryptDecryptRoundTrip(t *testing.T) {
	plaintext := []byte("super-secret-access-token")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)
	require.NotEmpty(t, ciphertext)
	require.Len(t, ciphertext, headerSize+len(plaintext)+16) // header + plaintext + GCM tag

	decrypted, err := decrypt(ciphertext, aad, testKey)
	require.NoError(t, err)
	require.Equal(t, plaintext, decrypted)
}

func TestSamePlaintextDifferentCiphertext(t *testing.T) {
	plaintext := []byte("same-plaintext")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	c1, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)
	c2, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)
	require.NotEqual(t, c1, c2, "same plaintext encrypted twice must produce different ciphertexts")

	// Both must decrypt correctly.
	d1, err := decrypt(c1, aad, testKey)
	require.NoError(t, err)
	require.Equal(t, plaintext, d1)
	d2, err := decrypt(c2, aad, testKey)
	require.NoError(t, err)
	require.Equal(t, plaintext, d2)
}

func TestTamperedCiphertextFails(t *testing.T) {
	plaintext := []byte("tamper-me")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	// Flip a byte in the ciphertext payload (not the header).
	tampered := make([]byte, len(ciphertext))
	copy(tampered, ciphertext)
	tampered[headerSize] ^= 0xFF

	_, err = decrypt(tampered, aad, testKey)
	require.Error(t, err)
}

func TestWrongKeyFails(t *testing.T) {
	plaintext := []byte("wrong-key-test")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	wrongKey := make([]byte, 32)
	_, err = decrypt(ciphertext, aad, wrongKey)
	require.Error(t, err)
}

func TestWrongAADFails(t *testing.T) {
	plaintext := []byte("aad-test")
	aad1, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aad2, err := buildAAD(testOtherOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad1, testKey)
	require.NoError(t, err)

	// Decrypt with different org ID AAD → must fail.
	_, err = decrypt(ciphertext, aad2, testKey)
	require.Error(t, err)
}

func TestCrossMailboxSubstitutionFails(t *testing.T) {
	plaintext := []byte("cross-mailbox")
	aadA, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aadB, err := buildAAD(testOrgID, testOtherMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aadA, testKey)
	require.NoError(t, err)

	// Decrypt with mailbox B's AAD → must fail.
	_, err = decrypt(ciphertext, aadB, testKey)
	require.Error(t, err)
}

func TestCrossOrganizationSubstitutionFails(t *testing.T) {
	plaintext := []byte("cross-org")
	aadA, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aadB, err := buildAAD(testOtherOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aadA, testKey)
	require.NoError(t, err)

	// Decrypt with org B's AAD → must fail.
	_, err = decrypt(ciphertext, aadB, testKey)
	require.Error(t, err)
}

func TestDifferentTokenPurposeFails(t *testing.T) {
	plaintext := []byte("purpose-test")
	aadAccess, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aadRefresh, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeRefreshToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aadAccess, testKey)
	require.NoError(t, err)

	// Decrypt with refresh token AAD → must fail.
	_, err = decrypt(ciphertext, aadRefresh, testKey)
	require.Error(t, err)
}

func TestDifferentProviderFails(t *testing.T) {
	plaintext := []byte("provider-test")
	aadGmail, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aadOutlook, err := buildAAD(testOrgID, testMailboxID, "outlook", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aadGmail, testKey)
	require.NoError(t, err)

	// Decrypt with Outlook AAD → must fail.
	_, err = decrypt(ciphertext, aadOutlook, testKey)
	require.Error(t, err)
}

func TestTruncatedCiphertextFails(t *testing.T) {
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	// Too short: only header, no payload.
	tooShort := []byte{formatVersion, keyVersion, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	_, err = decrypt(tooShort, aad, testKey)
	require.Error(t, err)
}

func TestUnknownFormatVersionFails(t *testing.T) {
	plaintext := []byte("version-test")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	// Corrupt the format version byte.
	corrupt := make([]byte, len(ciphertext))
	copy(corrupt, ciphertext)
	corrupt[0] = 99

	_, err = decrypt(corrupt, aad, testKey)
	require.Error(t, err)
}

func TestUnknownKeyVersionFails(t *testing.T) {
	plaintext := []byte("key-version-test")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	// Corrupt the key version byte.
	corrupt := make([]byte, len(ciphertext))
	copy(corrupt, ciphertext)
	corrupt[1] = 99

	_, err = decrypt(corrupt, aad, testKey)
	require.Error(t, err)
}

func TestBuildAADDeterministic(t *testing.T) {
	aad1, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	aad2, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	require.Equal(t, aad1, aad2)

	// Different org → different AAD.
	aad3, err := buildAAD(testOtherOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)
	require.NotEqual(t, aad1, aad3)
}

func TestBuildAADIncludesAllFields(t *testing.T) {
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	// Header: format_version(1) + key_version(1)
	require.Equal(t, byte(1), aad[0])
	require.Equal(t, byte(1), aad[1])

	// Org ID bytes (16 bytes) starting at offset 2.
	orgBytes, err := testOrgID.MarshalBinary()
	require.NoError(t, err)
	require.Equal(t, orgBytes, aad[2:18])

	// Mailbox ID bytes (16 bytes) starting at offset 18.
	mbBytes, err := testMailboxID.MarshalBinary()
	require.NoError(t, err)
	require.Equal(t, mbBytes, aad[18:34])

	// Provider and purpose are length-prefixed after offset 34.
	require.Greater(t, len(aad), 34)
}

func TestErrorsDoNotLeakPlaintext(t *testing.T) {
	plaintext := []byte("secret-token-value")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	// Tamper with ciphertext.
	tampered := make([]byte, len(ciphertext))
	copy(tampered, ciphertext)
	tampered[headerSize] ^= 0xFF

	_, err = decrypt(tampered, aad, testKey)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret-token-value")
	require.NotContains(t, err.Error(), string(plaintext))
}

func TestErrorsDoNotLeakKey(t *testing.T) {
	plaintext := []byte("leak-test")
	aad, err := buildAAD(testOrgID, testMailboxID, "gmail", purposeAccessToken)
	require.NoError(t, err)

	ciphertext, err := encrypt(plaintext, aad, testKey)
	require.NoError(t, err)

	wrongKey := make([]byte, 32)
	_, err = decrypt(ciphertext, aad, wrongKey)
	require.Error(t, err)
	require.NotContains(t, err.Error(), string(testKey))
}
