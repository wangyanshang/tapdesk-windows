package ui

import "fmt"

// AppVersion is injectable via -ldflags "-X mactap-windows/ui.AppVersion=1.1.4".
var AppVersion = "1.1.4"

// Locale identifies the UI display language.
type Locale string

const (
	LocaleEN Locale = "en"
	LocaleZH Locale = "zh"
)

// IsChineseLangID returns true when a Windows LANGID (from GetUserDefaultUILanguage)
// has primary language LANG_CHINESE (0x0004), covering zh-CN/zh-TW/zh-HK/zh-SG/zh-MO.
// All non-Chinese LANGIDs (including 0) default cleanly to English.
func IsChineseLangID(langID uint16) bool {
	const primaryLangMask uint16 = 0x03FF
	const langChinese uint16 = 0x0004
	return (langID & primaryLangMask) == langChinese
}

// Strings holds all user-facing text for the Windows tray menu and Pairing Card.
type Strings struct {
	WindowTitle         string
	TrayTip             string
	HeaderTitle         string
	StatusReadyFmt      string
	StatusConnectingFmt string
	AgentReadyFmt       string
	AgentReadyZero      string
	AgentDisabledLabel  string
	OfflineLabel        string
	CodeCardTitle       string
	CodeRefreshFmt      string
	CodeCooldownFmt     string
	BtnCopyCode         string
	BtnRefreshCode      string
	BtnCopied           string
	BtnRestartAdmin     string
	BtnAlreadyAdmin     string
	QRPrompt            string
	LegacyShownFmt      string
	LegacyHiddenHint    string
	BtnShowLegacy       string
	BtnHideLegacy       string
	BtnCopyLegacy       string
	RelaySectionLabel   string
	RelayEnvHint        string
	BtnApplyRelay       string
	BtnDefaultRelay     string
	RelaySavedToast     string
	RelayInvalidToast   string
	ScopeNote           string
	MenuShowCard        string
	MenuCopyCode        string
	MenuAgentStatusFmt  string
	MenuAgentDisabled   string
	MenuRelayGlobal     string
	MenuPreventSleep    string
	MenuStartAtLogin    string
	MenuRestartAdmin    string
	MenuAlreadyAdmin    string
	MenuQuit            string
}

// FormatAgentStatus returns a localized one-line summary of embedded ade.v1 readiness and detected CLIs.
func (s Strings) FormatAgentStatus(ready bool, cliCount int) string {
	if !ready {
		return s.AgentDisabledLabel
	}
	if cliCount <= 0 {
		return s.AgentReadyZero
	}
	return fmt.Sprintf(s.AgentReadyFmt, cliCount)
}

// FormatMenuAgentStatus returns a localized tray menu status line for the embedded ade.v1 engine.
func (s Strings) FormatMenuAgentStatus(ready bool, cliCount int) string {
	if !ready {
		return s.MenuAgentDisabled
	}
	return fmt.Sprintf(s.MenuAgentStatusFmt, cliCount)
}

// StringsFor returns the localized UI string table for locale.
// Non-Chinese locales default to native English with zero hardcoded Chinese.
func StringsFor(locale Locale) Strings {
	ver := AppVersion
	if ver == "" {
		ver = "1.1.4"
	}
	if locale == LocaleZH {
		return Strings{
			WindowTitle:         "掌控电脑 · TapDesk v" + ver,
			TrayTip:             "掌控电脑 · TapDesk v" + ver,
			HeaderTitle:         "掌控电脑 · TapDesk",
			StatusReadyFmt:      "LAN %s:%d  ·  5G 穿透已就绪",
			StatusConnectingFmt: "LAN %s:%d  ·  5G 穿透连接中",
			AgentReadyFmt:       "AI 指挥舱 (ade.v1) 就绪 · 检测到 %d 个 CLI",
			AgentReadyZero:      "AI 指挥舱 (ade.v1) 就绪 · 未检测到 CLI（支持自定义）",
			AgentDisabledLabel:  "AI 指挥舱 (ade.v1) 未启用",
			OfflineLabel:        "离线",
			CodeCardTitle:       "6 位动态配对码（推荐 · 自动免密登录）",
			CodeRefreshFmt:      "%ds 后刷新",
			CodeCooldownFmt:     "冷却 %ds",
			BtnCopyCode:         "复制 6 位配对码",
			BtnRefreshCode:      "刷新配对码",
			BtnCopied:           "已复制 ✓",
			BtnRestartAdmin:     "以管理员身份重启（支持任务管理器等）",
			BtnAlreadyAdmin:     "已获管理员权限 ✓",
			QRPrompt:            "或扫码配对（首次连接需输入下方 8 位兼容口令）",
			LegacyShownFmt:      "8 位兼容口令：%s（扫码首次连接使用 · RFB 端口 %d）",
			LegacyHiddenHint:    "6 位配对码自动免密登录；扫码配对首次连接需输入下方 8 位兼容口令",
			BtnShowLegacy:       "显示 8 位兼容口令",
			BtnHideLegacy:       "隐藏 8 位兼容口令",
			BtnCopyLegacy:       "复制口令",
			RelaySectionLabel:   "5G 中继地址（全球边缘默认 / 支持自建）",
			RelayEnvHint:        "已由环境变量 TAPDESK_RELAY_URL 覆盖",
			BtnApplyRelay:       "应用",
			BtnDefaultRelay:     "恢复默认",
			RelaySavedToast:     "中继地址已保存并重连",
			RelayInvalidToast:   "无效的中继 URL（需 https:// 或 http://）",
			ScopeNote:           "v" + ver + " 用户态说明（未签名）：支持桌面远控、剪贴板、局域网快传、窗口聚焦与 AI 指挥舱 (ade.v1)。控制任务管理器等管理员窗口请点击「以管理员身份重启」；暂不支持 UAC 与锁屏。",
			MenuShowCard:        "显示配对卡片",
			MenuCopyCode:        "复制 6 位配对码",
			MenuAgentStatusFmt:  "AI 指挥舱 (ade.v1)：就绪 · %d 个 CLI",
			MenuAgentDisabled:   "AI 指挥舱 (ade.v1)：未启用",
			MenuRelayGlobal:     "5G 中继：全球边缘节点（默认）",
			MenuPreventSleep:    "保持唤醒",
			MenuStartAtLogin:    "开机自启",
			MenuRestartAdmin:    "以管理员身份重启（支持任务管理器等）",
			MenuAlreadyAdmin:    "已获管理员权限 ✓",
			MenuQuit:            "退出",
		}
	}
	return Strings{
		WindowTitle:         "TapDesk v" + ver,
		TrayTip:             "TapDesk v" + ver,
		HeaderTitle:         "TapDesk",
		StatusReadyFmt:      "LAN %s:%d  ·  5G Relay Ready",
		StatusConnectingFmt: "LAN %s:%d  ·  Connecting 5G Relay...",
		AgentReadyFmt:       "Agent Cockpit (ade.v1) Ready · %d CLI(s) detected",
		AgentReadyZero:      "Agent Cockpit (ade.v1) Ready · 0 CLIs detected",
		AgentDisabledLabel:  "Agent Cockpit (ade.v1) Disabled",
		OfflineLabel:        "Offline",
		CodeCardTitle:       "6-Digit Pairing Code (Recommended · Passwordless)",
		CodeRefreshFmt:      "Refreshes in %ds",
		CodeCooldownFmt:     "Cooldown %ds",
		BtnCopyCode:         "Copy 6-Digit Code",
		BtnRefreshCode:      "Refresh Code",
		BtnCopied:           "Copied ✓",
		BtnRestartAdmin:     "Restart as Administrator",
		BtnAlreadyAdmin:     "Running as Administrator ✓",
		QRPrompt:            "Or scan QR (first connect needs 8-char passcode below)",
		LegacyShownFmt:      "8-char passcode: %s (for QR first connect · RFB %d)",
		LegacyHiddenHint:    "6-digit code enables automatic passwordless login; QR scan needs the 8-char compatibility passcode below on first connect.",
		BtnShowLegacy:       "Show 8-Char Passcode",
		BtnHideLegacy:       "Hide 8-Char Passcode",
		BtnCopyLegacy:       "Copy Passcode",
		RelaySectionLabel:   "5G Relay URL (Global Edge or Self-Hosted)",
		RelayEnvHint:        "Overridden by TAPDESK_RELAY_URL env var",
		BtnApplyRelay:       "Apply",
		BtnDefaultRelay:     "Default",
		RelaySavedToast:     "Relay URL saved — reconnecting",
		RelayInvalidToast:   "Invalid relay URL (use https:// or http://)",
		ScopeNote:           "v" + ver + " (unsigned): Desktop control, clipboard, LAN drop, window focus & Agent Cockpit (ade.v1). For Task Manager or elevated apps, click Restart as Administrator; UAC & lock screen unsupported.",
		MenuShowCard:        "Show Pairing Card",
		MenuCopyCode:        "Copy 6-Digit Code",
		MenuAgentStatusFmt:  "Agent Cockpit (ade.v1): Ready (%d CLI)",
		MenuAgentDisabled:   "Agent Cockpit (ade.v1): Disabled",
		MenuRelayGlobal:     "5G Relay: Global Edge (Default)",
		MenuPreventSleep:    "Prevent Sleep",
		MenuStartAtLogin:    "Start at Login",
		MenuRestartAdmin:    "Restart as Administrator",
		MenuAlreadyAdmin:    "Running as Administrator ✓",
		MenuQuit:            "Quit",
	}
}
