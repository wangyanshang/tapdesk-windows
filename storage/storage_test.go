package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestStoreLoadOrCreateAndReload(t *testing.T) {
	dir := t.TempDir()
	st := &Store{
		Path:      filepath.Join(dir, "state.dat"),
		Protector: NewPlatformProtector(),
	}

	hs1, created1, err := st.LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate #1: %v", err)
	}
	if !created1 {
		t.Fatalf("expected created=true on first launch")
	}
	if hs1.RelayURL != DefaultRelayURL {
		t.Fatalf("expected default relay URL %q, got %q", DefaultRelayURL, hs1.RelayURL)
	}
	if hs1.RelayURL != "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/" {
		t.Fatalf("DefaultRelayURL must match iOS/Mac unified default, got %q", hs1.RelayURL)
	}
	if len(hs1.RFBSecret) != RFBSecretLength {
		t.Fatalf("expected 8-char rfbSecret, got %d", len(hs1.RFBSecret))
	}
	key1, err := hs1.SharedKey()
	if err != nil || len(key1) != SharedKeyLength {
		t.Fatalf("invalid sharedKey: %v", err)
	}

	hs1.PreventSleep = true
	hs1.RelayURL = "https://relay.example.com/"
	if err := st.Save(hs1); err != nil {
		t.Fatalf("Save: %v", err)
	}

	hs2, created2, err := st.LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate #2: %v", err)
	}
	if created2 {
		t.Fatalf("expected created=false on reload")
	}
	if hs2.HostID != hs1.HostID || hs2.RFBSecret != hs1.RFBSecret || hs2.SharedKeyB64 != hs1.SharedKeyB64 || !hs2.PreventSleep || hs2.RelayURL != "https://relay.example.com/" {
		t.Fatalf("reloaded state mismatch: got %+v want %+v", hs2, hs1)
	}
}

func TestNormalizeAndResolveRelayURL(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "https://relay.tapdesk.app", want: "https://relay.tapdesk.app/"},
		{in: "https://relay.tapdesk.app/custom", want: "https://relay.tapdesk.app/custom/"},
		{in: "wss://relay.tapdesk.app/v3", want: "https://relay.tapdesk.app/v3/"},
		{in: "ws://127.0.0.1:18910", want: "http://127.0.0.1:18910/"},
		{in: "https://selfhosted.example.com/relay", want: "https://selfhosted.example.com/relay/"},
		{in: "", wantErr: true},
		{in: "ftp://relay.tapdesk.app/", wantErr: true},
		{in: "https://", wantErr: true},
		{in: "https://user:pass@relay.tapdesk.app/", wantErr: true},
	}
	for _, tc := range cases {
		got, err := NormalizeRelayURL(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeRelayURL(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeRelayURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	// Default resolution without env override
	t.Setenv(EnvRelayURL, "")
	if u, fromEnv := ResolveEffectiveRelayURL(""); u != DefaultRelayURL || fromEnv {
		t.Fatalf("ResolveEffectiveRelayURL('') = (%q, %v), want (%q, false)", u, fromEnv, DefaultRelayURL)
	}
	customSaved := "https://selfhosted.example.com/relay/"
	if u, fromEnv := ResolveEffectiveRelayURL(customSaved); u != customSaved || fromEnv {
		t.Fatalf("ResolveEffectiveRelayURL(saved) = (%q, %v), want (%q, false)", u, fromEnv, customSaved)
	}

	// TAPDESK_RELAY_URL env override takes precedence
	t.Setenv(EnvRelayURL, "https://custom.relay.example")
	if u, fromEnv := ResolveEffectiveRelayURL(customSaved); u != "https://custom.relay.example/" || !fromEnv {
		t.Fatalf("ResolveEffectiveRelayURL(env) = (%q, %v), want ('https://custom.relay.example/', true)", u, fromEnv)
	}
}

func TestNewUUIDv4UppercaseAndLegacyStateMigration(t *testing.T) {
	upperUUIDv4Re := regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}$`)
	for i := 0; i < 16; i++ {
		id, err := NewUUIDv4()
		if err != nil {
			t.Fatalf("NewUUIDv4: %v", err)
		}
		if !upperUUIDv4Re.MatchString(id) || strings.ToUpper(id) != id {
			t.Fatalf("NewUUIDv4() = %q, want strictly uppercase RFC 4122 UUIDv4", id)
		}
	}

	// Simulate an existing v1.1.0 state.dat on disk containing a lowercase HostID.
	dir := t.TempDir()
	st := &Store{
		Path:      filepath.Join(dir, "state.dat"),
		Protector: NewPlatformProtector(),
	}
	orig, err := GenerateInitialState()
	if err != nil {
		t.Fatalf("GenerateInitialState: %v", err)
	}
	lowerID := "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	orig.HostID = lowerID
	origKey := orig.SharedKeyB64
	origSecret := orig.RFBSecret

	rawJSON, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("marshal legacy state: %v", err)
	}
	protected, err := st.Protector.Protect(rawJSON)
	if err != nil {
		t.Fatalf("protect legacy state: %v", err)
	}
	if err := os.WriteFile(st.Path, protected, 0o600); err != nil {
		t.Fatalf("write legacy state: %v", err)
	}

	// LoadOrCreate must normalize HostID to uppercase, preserve SharedKey & RFBSecret, and persist back to disk.
	loaded, created, err := st.LoadOrCreate()
	if err != nil {
		t.Fatalf("LoadOrCreate migration: %v", err)
	}
	if created {
		t.Fatalf("expected created=false when migrating existing state.dat")
	}
	wantUpper := strings.ToUpper(lowerID)
	if loaded.HostID != wantUpper {
		t.Fatalf("migrated HostID = %q, want %q", loaded.HostID, wantUpper)
	}
	if loaded.SharedKeyB64 != origKey || loaded.RFBSecret != origSecret {
		t.Fatalf("migration altered secrets: sharedKey or rfbSecret changed")
	}

	// Read raw persisted bytes back directly from disk to confirm uppercase HostID was saved.
	diskRaw, err := os.ReadFile(st.Path)
	if err != nil {
		t.Fatalf("read migrated state.dat: %v", err)
	}
	diskPlain, err := st.Protector.Unprotect(diskRaw)
	if err != nil {
		t.Fatalf("unprotect migrated state.dat: %v", err)
	}
	var diskState HostState
	if err := json.Unmarshal(diskPlain, &diskState); err != nil {
		t.Fatalf("unmarshal migrated state.dat: %v", err)
	}
	if diskState.HostID != wantUpper || diskState.SharedKeyB64 != origKey || diskState.RFBSecret != origSecret {
		t.Fatalf("persisted migrated state mismatch: hostId=%q want=%q", diskState.HostID, wantUpper)
	}
}
