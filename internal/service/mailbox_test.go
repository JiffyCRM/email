package service

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/JiffyCRM/email/internal/auth"
	membershipv1 "github.com/JiffyCRM/membership/api/membership/v1"
)

// fakeTokenStore implements TokenStore for testing in mailbox tests.

// fakeMailboxStore is an in-memory MailboxStore used for service-layer tests.
type fakeMailboxStore struct {
	mailboxes         map[uuid.UUID]Mailbox
	registerErr       error
	disconnectErr     error
	listCalls         int
	registerCalls     int
	disconnectCalls   int
	getMailboxCalls   int
	lastRegisterOrg   uuid.UUID
	lastDisconnectOrg uuid.UUID
	lastDisconnectID  uuid.UUID
}

func newFakeMailboxStore() *fakeMailboxStore {
	return &fakeMailboxStore{mailboxes: make(map[uuid.UUID]Mailbox)}
}

func (f *fakeMailboxStore) ListMailboxes(ctx context.Context, organizationID uuid.UUID) ([]Mailbox, error) {
	f.listCalls++
	var out []Mailbox
	for _, m := range f.mailboxes {
		if m.OrganizationID == organizationID {
			out = append(out, m)
		}
	}
	return out, nil
}

func (f *fakeMailboxStore) RegisterMailbox(ctx context.Context, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error) {
	f.registerCalls++
	f.lastRegisterOrg = organizationID
	if f.registerErr != nil {
		return nil, f.registerErr
	}
	for _, m := range f.mailboxes {
		if m.OrganizationID == organizationID && m.Provider == provider && m.ProviderAccountID == providerAccountID {
			return nil, ErrMailboxAlreadyExists
		}
	}
	m := Mailbox{
		MailboxID:         uuid.New(),
		OrganizationID:    organizationID,
		Provider:          provider,
		ProviderAccountID: providerAccountID,
		EmailAddressHash:  emailAddressHash,
		Status:            "connected",
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}
	f.mailboxes[m.MailboxID] = m
	return &m, nil
}

func (f *fakeMailboxStore) RegisterMailboxTx(ctx context.Context, tx pgx.Tx, organizationID uuid.UUID, provider, providerAccountID string, emailAddressHash []byte) (*Mailbox, error) {
	return f.RegisterMailbox(ctx, organizationID, provider, providerAccountID, emailAddressHash)
}

func (f *fakeMailboxStore) DisconnectMailbox(ctx context.Context, organizationID, mailboxID uuid.UUID) error {
	f.disconnectCalls++
	f.lastDisconnectOrg = organizationID
	f.lastDisconnectID = mailboxID
	if f.disconnectErr != nil {
		return f.disconnectErr
	}
	m, ok := f.mailboxes[mailboxID]
	if !ok || m.OrganizationID != organizationID {
		return ErrMailboxNotFound
	}
	m.Status = "disconnected"
	m.UpdatedAt = time.Now()
	f.mailboxes[mailboxID] = m
	return nil
}

func (f *fakeMailboxStore) GetMailboxOrganization(ctx context.Context, mailboxID uuid.UUID) (uuid.UUID, error) {
	m, ok := f.mailboxes[mailboxID]
	if !ok {
		return uuid.Nil, ErrMailboxNotFound
	}
	return m.OrganizationID, nil
}

func (f *fakeMailboxStore) GetMailboxByIDAndOrg(ctx context.Context, mailboxID, organizationID uuid.UUID) (*Mailbox, error) {
	f.getMailboxCalls++
	m, ok := f.mailboxes[mailboxID]
	if !ok || m.OrganizationID != organizationID {
		return nil, ErrMailboxNotFound
	}
	return &m, nil
}

// denyPermissionChecker denies every permission check.
type denyPermissionChecker struct{}

func (d denyPermissionChecker) CheckPermission(context.Context, uuid.UUID, uuid.UUID, string) (bool, error) {
	return false, nil
}

func (d denyPermissionChecker) ListMyOrganizations(context.Context) ([]*membershipv1.Organization, error) {
	return nil, nil
}

// allowPermissionChecker allows every permission check.
type allowPermissionChecker struct {
	organizations []*membershipv1.Organization
}

func (a allowPermissionChecker) CheckPermission(context.Context, uuid.UUID, uuid.UUID, string) (bool, error) {
	return true, nil
}

func (a allowPermissionChecker) ListMyOrganizations(context.Context) ([]*membershipv1.Organization, error) {
	if a.organizations != nil {
		return a.organizations, nil
	}
	return nil, nil
}

func TestListMailboxesRequiresMailboxRead(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(denyPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.ListMailboxes(ctx, orgID)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Zero(t, store.listCalls, "store must not be called when permission is denied")
}

func TestRegisterMailboxRequiresMailboxManage(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(denyPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.RegisterMailbox(ctx, orgID, "gmail", "sub123", []byte("hash"))
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Zero(t, store.registerCalls, "store must not be called when permission is denied")
}

func TestDisconnectMailboxRequiresMailboxManage(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	mailboxID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(denyPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.DisconnectMailbox(ctx, orgID, mailboxID)
	require.Error(t, err)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Zero(t, store.disconnectCalls, "store must not be called when permission is denied")
}

func TestListMailboxesOrgIsolation(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgA := uuid.New()
	orgB := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.RegisterMailbox(ctx, orgA, "gmail", "sub-a", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)

	mailboxes, err := svc.ListMailboxes(ctx, orgB)
	require.NoError(t, err)
	require.Empty(t, mailboxes, "orgB must not see orgA mailboxes")

	mailboxes, err = svc.ListMailboxes(ctx, orgA)
	require.NoError(t, err)
	require.Len(t, mailboxes, 1)
	require.Equal(t, orgA, mailboxes[0].OrganizationID)
	require.Nil(t, mailboxes[0].EmailAddressHash, "email address hash must not be exposed in list results")
}

func TestDisconnectMailboxOrgIsolation(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgA := uuid.New()
	orgB := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	m, err := svc.RegisterMailbox(ctx, orgA, "gmail", "sub-a", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)

	// Disconnecting orgA's mailbox using orgB must not modify it.
	err = svc.DisconnectMailbox(ctx, orgB, m.MailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err), "foreign-organization disconnect must not succeed")

	// orgA's mailbox must remain connected.
	mailboxes, err := svc.ListMailboxes(ctx, orgA)
	require.NoError(t, err)
	require.Len(t, mailboxes, 1)
	require.Equal(t, "connected", mailboxes[0].Status)

	// Disconnecting by orgA succeeds.
	require.NoError(t, svc.DisconnectMailbox(ctx, orgA, m.MailboxID))
	mailboxes, err = svc.ListMailboxes(ctx, orgA)
	require.NoError(t, err)
	require.Equal(t, "disconnected", mailboxes[0].Status)
}

func TestRegisterMailboxValid(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	hash := bytes.Repeat([]byte{0xab}, 32)
	m, err := svc.RegisterMailbox(ctx, orgID, "gmail", "google-sub-123", hash)
	require.NoError(t, err)
	require.Equal(t, orgID, m.OrganizationID)
	require.Equal(t, "gmail", m.Provider)
	require.Equal(t, "google-sub-123", m.ProviderAccountID)
	require.Equal(t, "connected", m.Status)
	require.Nil(t, m.EmailAddressHash, "email address hash must not be exposed in register result")
	require.NotEmpty(t, m.MailboxID, "mailbox ID must be returned")
}

func TestRegisterMailboxDuplicateHandledPredictably(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.RegisterMailbox(ctx, orgID, "gmail", "google-sub-123", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)

	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "google-sub-123", bytes.Repeat([]byte{0xcd}, 32))
	require.Error(t, err)
	require.Equal(t, codes.AlreadyExists, status.Code(err), "duplicate registration must return AlreadyExists")

	// Same provider+account under a different organization must be allowed.
	otherOrg := uuid.New()
	_, err = svc.RegisterMailbox(ctx, otherOrg, "gmail", "google-sub-123", bytes.Repeat([]byte{0xef}, 32))
	require.NoError(t, err, "same provider account under a different org must be allowed")
}

func TestRegisterMailboxRejectsInvalidOrganizationID(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.RegisterMailbox(ctx, uuid.Nil, "gmail", "sub", []byte("hash"))
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRegisterMailboxRejectsInvalidHashLength(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	// 31-byte hash must be rejected.
	_, err := svc.RegisterMailbox(ctx, orgID, "gmail", "sub", bytes.Repeat([]byte{0xab}, 31))
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	// 32-byte hash must be accepted.
	validHash := bytes.Repeat([]byte{0xab}, 32)
	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "sub", validHash)
	require.NoError(t, err)

	// 33-byte hash must be rejected.
	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "sub", bytes.Repeat([]byte{0xab}, 33))
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestRegisterMailboxRejectsEmptyInputs(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	_, err := svc.RegisterMailbox(ctx, orgID, "", "sub", []byte("hash"))
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "", []byte("hash"))
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "sub", nil)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = svc.RegisterMailbox(ctx, orgID, "gmail", "sub", []byte{})
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestDisconnectMailboxExistingBecomesDisconnected(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	m, err := svc.RegisterMailbox(ctx, orgID, "gmail", "sub", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)
	require.Equal(t, "connected", m.Status)

	require.NoError(t, svc.DisconnectMailbox(ctx, orgID, m.MailboxID))

	mailboxes, err := svc.ListMailboxes(ctx, orgID)
	require.NoError(t, err)
	require.Len(t, mailboxes, 1)
	require.Equal(t, "disconnected", mailboxes[0].Status)
}

func TestDisconnectMailboxRepeatedPredictably(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	m, err := svc.RegisterMailbox(ctx, orgID, "gmail", "sub", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)

	require.NoError(t, svc.DisconnectMailbox(ctx, orgID, m.MailboxID))
	require.NoError(t, svc.DisconnectMailbox(ctx, orgID, m.MailboxID), "repeated disconnect must be predictable")
}

func TestDisconnectMailboxRejectsZeroMailboxID(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	err := svc.DisconnectMailbox(ctx, orgID, uuid.Nil)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "zero mailbox ID must return InvalidArgument")
	require.Zero(t, store.disconnectCalls, "store must not be called for zero mailbox ID")
}

func TestDisconnectMailboxMissingOrForeign(t *testing.T) {
	ctx := auth.NewContextWithUserID(context.Background(), uuid.New())
	orgID := uuid.New()
	otherOrg := uuid.New()
	store := newFakeMailboxStore()
	svc := New(allowPermissionChecker{}, store, &fakeOAuthStore{}, &fakeTokenStore{}, nil, "", "", "", []string{}, []byte{}, 30*time.Second, &fakeOAuthProvider{}, slogTestLogger())

	missingID := uuid.New()
	err := svc.DisconnectMailbox(ctx, orgID, missingID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err), "missing mailbox must return NotFound")

	m, err := svc.RegisterMailbox(ctx, otherOrg, "gmail", "sub", bytes.Repeat([]byte{0xab}, 32))
	require.NoError(t, err)

	err = svc.DisconnectMailbox(ctx, orgID, m.MailboxID)
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err), "foreign-organization mailbox must return NotFound")

	// otherOrg's mailbox must be unaffected.
	mailboxes, err := svc.ListMailboxes(ctx, otherOrg)
	require.NoError(t, err)
	require.Len(t, mailboxes, 1)
	require.Equal(t, "connected", mailboxes[0].Status)
}
