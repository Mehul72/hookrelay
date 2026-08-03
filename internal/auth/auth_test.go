package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Mehul72/hookrelay/internal/auth"
	"github.com/Mehul72/hookrelay/internal/database"
	"github.com/Mehul72/hookrelay/internal/events"
)

func TestGenerateAPIKeyShape(t *testing.T) {
	k, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatalf("GenerateAPIKey: %v", err)
	}
	if !strings.HasPrefix(k.Plaintext, "hr_") {
		t.Fatalf("key should start with hr_, got %q", k.Plaintext)
	}
	if strings.Count(k.Plaintext, "_") != 2 {
		t.Fatalf("key should have exactly two separators, got %q", k.Plaintext)
	}
	if len(k.Hash) != 32 {
		t.Fatalf("hash should be 32 bytes (SHA-256), got %d", len(k.Hash))
	}
	if strings.Contains(string(k.Hash), k.Plaintext) {
		t.Fatal("the stored hash must not embed the plaintext")
	}
	// The prefix is stored for identification and must not be enough to reconstruct
	// the key.
	if strings.Contains(k.Prefix, strings.Split(k.Plaintext, "_")[2]) {
		t.Fatal("the stored prefix must not contain the secret portion")
	}
}

func TestGeneratedKeysAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		k, err := auth.GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		if seen[k.Plaintext] {
			t.Fatal("generated a duplicate API key")
		}
		seen[k.Plaintext] = true
	}
}

func TestHashKeyIsDeterministicAndDistinct(t *testing.T) {
	a := auth.HashKey("hr_abc_def")
	b := auth.HashKey("hr_abc_def")
	c := auth.HashKey("hr_abc_deg")

	if string(a) != string(b) {
		t.Fatal("hashing the same key twice must give the same result")
	}
	if string(a) == string(c) {
		t.Fatal("different keys must hash differently")
	}
}

func TestExtractKey(t *testing.T) {
	valid := "hr_abcdefghij_klmnopqrstuvwxyz"

	tests := []struct {
		name    string
		header  string
		want    string
		wantErr error
	}{
		{"bearer scheme", "Bearer " + valid, valid, nil},
		{"lowercase bearer", "bearer " + valid, valid, nil},
		{"mixed case bearer", "BeArEr " + valid, valid, nil},
		{"bare key", valid, valid, nil},
		{"surrounding whitespace", "  " + valid + "  ", valid, nil},
		{"empty header", "", "", auth.ErrNoCredentials},
		{"whitespace only", "   ", "", auth.ErrNoCredentials},
		{"wrong scheme", "Basic " + valid, "", auth.ErrMalformedKey},
		{"missing prefix", "abc_def_ghi", "", auth.ErrMalformedKey},
		{"too few segments", "hr_abcdef", "", auth.ErrMalformedKey},
		{"too many segments", "hr_a_b_c", "", auth.ErrMalformedKey},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := auth.ExtractKey(tc.header)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("want %v, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// fakeLookup implements auth.TenantLookup without a database.
type fakeLookup struct {
	byHash map[string]*events.Tenant
	calls  int
}

func (f *fakeLookup) TenantByAPIKeyHash(_ context.Context, hash []byte) (*events.Tenant, error) {
	f.calls++
	if t, ok := f.byHash[string(hash)]; ok {
		return t, nil
	}
	return nil, database.ErrNotFound
}

func TestAuthenticate(t *testing.T) {
	key, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	tenant := &events.Tenant{ID: uuid.New(), Name: "acme"}
	lookup := &fakeLookup{byHash: map[string]*events.Tenant{string(key.Hash): tenant}}
	a := auth.NewAuthenticator(lookup)

	got, err := a.Authenticate(context.Background(), "Bearer "+key.Plaintext)
	if err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if got.ID != tenant.ID {
		t.Fatalf("resolved the wrong tenant: %s", got.ID)
	}
}

func TestAuthenticateRejectsUnknownKey(t *testing.T) {
	known, _ := auth.GenerateAPIKey()
	other, _ := auth.GenerateAPIKey()
	lookup := &fakeLookup{byHash: map[string]*events.Tenant{
		string(known.Hash): {ID: uuid.New()},
	}}
	a := auth.NewAuthenticator(lookup)

	if _, err := a.Authenticate(context.Background(), "Bearer "+other.Plaintext); !errors.Is(err, auth.ErrUnknownKey) {
		t.Fatalf("want ErrUnknownKey, got %v", err)
	}
}

// TestMalformedKeyNeverReachesTheDatabase matters for availability: an unauthenticated
// flood of junk headers must not become a flood of database queries.
func TestMalformedKeyNeverReachesTheDatabase(t *testing.T) {
	lookup := &fakeLookup{byHash: map[string]*events.Tenant{}}
	a := auth.NewAuthenticator(lookup)

	for _, header := range []string{"", "Basic abc", "garbage", "hr_only_two_x_segments_here"} {
		_, _ = a.Authenticate(context.Background(), header)
	}
	if lookup.calls != 0 {
		t.Fatalf("malformed credentials caused %d database lookups", lookup.calls)
	}
}

func TestConstantTimeEqual(t *testing.T) {
	a := []byte("0123456789abcdef")
	if !auth.ConstantTimeEqual(a, []byte("0123456789abcdef")) {
		t.Error("identical values should compare equal")
	}
	if auth.ConstantTimeEqual(a, []byte("0123456789abcdeg")) {
		t.Error("differing values should not compare equal")
	}
	if auth.ConstantTimeEqual(a, []byte("short")) {
		t.Error("different lengths should not compare equal")
	}
}
