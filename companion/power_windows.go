//go:build windows

package companion

import (
	"fmt"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modKernel32Pwr          = syscall.NewLazyDLL("kernel32.dll")
	modUser32Pwr            = syscall.NewLazyDLL("user32.dll")
	modNtdll                = syscall.NewLazyDLL("ntdll.dll")
	procSetThreadExecState  = modKernel32Pwr.NewProc("SetThreadExecutionState")
	procGetSystemPowerStat  = modKernel32Pwr.NewProc("GetSystemPowerStatus")
	procLockWorkStation     = modUser32Pwr.NewProc("LockWorkStation")
	procRtlGetVersion       = modNtdll.NewProc("RtlGetVersion")
)

const (
	esContinuous      uintptr = 0x80000000
	esSystemRequired  uintptr = 0x00000001
	esDisplayRequired uintptr = 0x00000002
)

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

type rtlOSVersionInfoW struct {
	OSVersionInfoSize uint32
	MajorVersion      uint32
	MinorVersion      uint32
	BuildNumber       uint32
	PlatformId        uint32
	CSDVersion        [128]uint16
}

// Win32PowerController manages SetThreadExecutionState, LockWorkStation, and battery status.
type Win32PowerController struct {
	mu          sync.Mutex
	awakeLocked bool
}

func NewPlatformPowerController() PowerController {
	return &Win32PowerController{}
}

func (p *Win32PowerController) SetAwake(enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	flags := esContinuous
	if enabled {
		flags |= esSystemRequired | esDisplayRequired
	}
	r, _, err := procSetThreadExecState.Call(flags)
	if r == 0 {
		return err
	}
	p.awakeLocked = enabled
	return nil
}

func (p *Win32PowerController) IsAwakeLocked() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.awakeLocked
}

func (p *Win32PowerController) LockScreen() error {
	r, _, err := procLockWorkStation.Call()
	if r == 0 {
		return err
	}
	return nil
}

func (p *Win32PowerController) BatteryInfo() (percent *int, pluggedIn *bool, charging *bool) {
	var st systemPowerStatus
	r, _, _ := procGetSystemPowerStat.Call(uintptr(unsafe.Pointer(&st)))
	if r == 0 {
		return nil, nil, nil
	}
	if st.BatteryFlag == 128 || st.BatteryLifePercent > 100 {
		// Desktop PC with no battery
		ac := st.ACLineStatus == 1
		return nil, &ac, nil
	}
	pct := int(st.BatteryLifePercent)
	ac := st.ACLineStatus == 1
	chg := (st.BatteryFlag & 8) != 0
	return &pct, &ac, &chg
}

func PlatformOSVersion() string {
	var info rtlOSVersionInfoW
	info.OSVersionInfoSize = uint32(unsafe.Sizeof(info))
	if procRtlGetVersion.Find() == nil {
		r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
		if r == 0 {
			name := "Windows 10"
			if info.MajorVersion >= 10 && info.BuildNumber >= 22000 {
				name = "Windows 11"
			}
			return fmt.Sprintf("%s (Build %d)", name, info.BuildNumber)
		}
	}
	return "Windows"
}
