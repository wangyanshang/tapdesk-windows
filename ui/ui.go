package ui

import "mactap-windows/pairing"

// StateSnapshot holds the current UI view model for the tray menu and Pairing Card.
type StateSnapshot struct {
	HostName             string
	LANIP                string
	TailscaleIP          string
	RFBPort              uint16
	CompanionPort        uint16
	RelayURL             string
	RelayOverriddenByEnv bool
	RelayConnected       bool
	PreventSleep         bool
	StartAtLogin         bool
	Code                 pairing.CodeSnapshot
	PairingURI           string
	RFBSecret            string
	CaptureBackend       string
	AgentReady           bool
	DetectedCLICount     int
	DetectedCLIs         []string
	IsElevated           bool
}

// Callbacks wires user clicks in the tray menu and Pairing Card back to the host controller.
type Callbacks struct {
	GetSnapshot           func() StateSnapshot
	CopySixDigitCode      func() error
	RefreshSixDigit       func()
	CopyLegacyPasscode    func() error
	SetRelayURL           func(rawURL string) error
	TogglePreventSleep    func()
	ToggleStartAtLogin    func()
	RestartAsAdmin        func(ownerHWND uintptr) error
	OnWindowHandleChanged func(hwnd uintptr)
	Quit                  func()
}

// Controller manages the native system tray and Pairing Card window.
type Controller interface {
	Run() error
	NotifyUpdate()
	Close()
}
