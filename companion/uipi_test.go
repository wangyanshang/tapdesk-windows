package companion

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestComputeUIPIBlockedTruthTable(t *testing.T) {
	cases := []struct {
		elev, fgElev, recent bool
		want                 bool
	}{
		{false, false, false, false},
		{false, false, true, true},
		{false, true, false, true},
		{false, true, true, true},
		{true, false, false, false},
		{true, false, true, false},
		{true, true, false, false},
		{true, true, true, false},
	}
	for _, tc := range cases {
		if got := ComputeUIPIBlocked(tc.elev, tc.fgElev, tc.recent); got != tc.want {
			t.Fatalf("ComputeUIPIBlocked(%v,%v,%v)=%v want %v", tc.elev, tc.fgElev, tc.recent, got, tc.want)
		}
	}
}

func TestCompanionStatusUIPIFieldsAndAppsActivateErrorCode(t *testing.T) {
	st := CompanionStatus{
		Platform:             "windows",
		ScreenSharingEnabled: true,
		IsElevated:           false,
		ForegroundElevated:   true,
		UIPIBlocked:          true,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	for k, want := range map[string]bool{
		"isElevated":         false,
		"foregroundElevated": true,
		"uipiBlocked":        true,
	} {
		v, ok := m[k]
		if !ok {
			t.Fatalf("missing additive JSON field %q in %s", k, string(raw))
		}
		if b, ok := v.(bool); !ok || b != want {
			t.Fatalf("field %q = %v, want %v", k, v, want)
		}
	}

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	srv, err := NewServer(ServerConfig{
		SharedKey:   key,
		AppSwitcher: &uipiBlockedAppSwitcher{},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	port, err := srv.Start(0)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	resp := sendControlReq(t, addr, key, CompanionRequest{
		V:        2,
		ID:       "req-uipi-act",
		TS:       time.Now().Unix(),
		Op:       "apps.activate",
		BundleID: "explorer.exe",
	})
	if resp.OK {
		t.Fatalf("expected apps.activate failure under UIPI, got %+v", resp)
	}
	if resp.ErrorCode != ErrCodeUIPIElevatedForeground {
		t.Fatalf("ErrorCode = %q, want %q (resp=%+v)", resp.ErrorCode, ErrCodeUIPIElevatedForeground, resp)
	}
}

type uipiBlockedAppSwitcher struct{}

func (u *uipiBlockedAppSwitcher) ListApps() []RunningAppInfo {
	return []RunningAppInfo{{PID: 42, BundleID: "Taskmgr.exe", Name: "Task Manager", IsActive: true}}
}

func (u *uipiBlockedAppSwitcher) ActivateApp(string, int32) ([]RunningAppInfo, error) {
	return nil, &CodedError{
		Code:    ErrCodeUIPIElevatedForeground,
		Message: "blocked by elevated foreground window",
	}
}

func (u *uipiBlockedAppSwitcher) FocusWindow(uint32, string, int32) (*WindowFocusResult, string, error) {
	return nil, ErrCodeUIPIElevatedForeground, &CodedError{
		Code:    ErrCodeUIPIElevatedForeground,
		Message: "blocked by elevated foreground window",
	}
}
