package ui

import (
	"fmt"
	"strings"
	"testing"
	"unicode"

	"mactap-windows/pairing"
)

type namedRect struct {
	name string
	rect LayoutRect
}

func assertNoOverlap(t *testing.T, group string, items []namedRect) {
	t.Helper()
	for i := 0; i < len(items); i++ {
		if items[i].rect.Width() <= 0 || items[i].rect.Height() <= 0 {
			t.Fatalf("%s: %s has non-positive size %+v", group, items[i].name, items[i].rect)
		}
		for j := i + 1; j < len(items); j++ {
			if items[i].rect.Overlaps(items[j].rect) {
				t.Fatalf("%s: overlap between %s %+v and %s %+v",
					group, items[i].name, items[i].rect, items[j].name, items[j].rect)
			}
		}
	}
}

func estimateTextWidthPx(text string, fontHeightPx int32) int32 {
	var total float64
	h := float64(fontHeightPx)
	for _, r := range text {
		switch {
		case r > 127 && (unicode.Is(unicode.Han, r) || unicode.Is(unicode.Common, r) || r >= 0x3000):
			total += h * 1.0
		case r == ' ':
			total += h * 0.28
		case unicode.IsUpper(r):
			total += h * 0.62
		default:
			total += h * 0.52
		}
	}
	return int32(total + 0.999)
}

func estimateWrappedLines(text string, maxWidthPx, fontHeightPx int32) int {
	if maxWidthPx <= 0 || strings.TrimSpace(text) == "" {
		return 1
	}
	lineLimit := float64(maxWidthPx)
	lines := 1
	var cur float64
	h := float64(fontHeightPx)

	// Measure word/rune chunks conservatively to mirror Win32 DT_WORDBREAK.
	runes := []rune(text)
	for i := 0; i < len(runes); {
		r := runes[i]
		if r == '\n' {
			lines++
			cur = 0
			i++
			continue
		}
		isCJK := r > 127 && (unicode.Is(unicode.Han, r) || r >= 0x3000)
		if isCJK || r == ' ' {
			w := float64(estimateTextWidthPx(string(r), fontHeightPx))
			if cur > 0 && cur+w > lineLimit {
				lines++
				if r == ' ' {
					cur = 0
				} else {
					cur = w
				}
			} else {
				cur += w
			}
			i++
			continue
		}
		// Keep ASCII words intact when wrapping.
		j := i
		for j < len(runes) {
			rj := runes[j]
			if rj == ' ' || rj == '\n' || (rj > 127 && (unicode.Is(unicode.Han, rj) || rj >= 0x3000)) {
				break
			}
			j++
		}
		wordW := float64(estimateTextWidthPx(string(runes[i:j]), fontHeightPx))
		if cur > 0 && cur+wordW > lineLimit {
			lines++
			cur = wordW
		} else {
			cur += wordW
		}
		if wordW > lineLimit && h > 0 {
			extra := int((wordW - 1) / lineLimit)
			lines += extra
			cur = wordW - float64(extra)*lineLimit
		}
		i = j
	}
	return lines
}

func TestDIPMinimumDimensionsAndGaps(t *testing.T) {
	dip := DIPCardLayout()
	if dip.HeaderTitle.Height() < 40 {
		t.Fatalf("HeaderTitle height = %d DIP, want >= 40", dip.HeaderTitle.Height())
	}
	if dip.QRPrompt.Height() < 36 {
		t.Fatalf("QRPrompt height = %d DIP, want >= 36", dip.QRPrompt.Height())
	}
	gapBelowQR := dip.LegacyLabel.Top - dip.QRBitmap.Bottom
	if gapBelowQR < 10 {
		t.Fatalf("LegacyLabel gap below QR = %d DIP, want >= 10", gapBelowQR)
	}
	if dip.LegacyLabel.Height() < 36 {
		t.Fatalf("LegacyLabel height = %d DIP, want >= 36", dip.LegacyLabel.Height())
	}
	if dip.BtnResetRelay.Width() < 86 {
		t.Fatalf("BtnResetRelay width = %d DIP, want >= 86", dip.BtnResetRelay.Width())
	}
	if dip.QRBitmap.Width() != dip.QRBitmap.Height() {
		t.Fatalf("QRBitmap must be square, got %dx%d", dip.QRBitmap.Width(), dip.QRBitmap.Height())
	}
}

func TestLayoutDisjointContainmentAndWorkAreaAcrossDPIs(t *testing.T) {
	dpis := []int32{96, 120, 144, 168, 192} // 100%, 125%, 150%, 175%, 200%
	monitors := []struct {
		name  string
		fullW int32
		fullH int32
	}{
		{name: "1080p", fullW: 1920, fullH: 1080},
		{name: "1440p", fullW: 2560, fullH: 1440},
		{name: "4K", fullW: 3840, fullH: 2160},
	}

	for _, mon := range monitors {
		for _, dpi := range dpis {
			taskbarH := ScaleDIP(48, dpi)
			ncW := ScaleDIP(16, dpi)
			ncH := ScaleDIP(39, dpi)
			work := LayoutRect{Left: 0, Top: 0, Right: mon.fullW, Bottom: mon.fullH - taskbarH}

			l := ComputeCardLayout(dpi, work, ncW, ncH)
			tag := fmt.Sprintf("%s@%ddpi", mon.name, dpi)

			if mon.name == "1080p" && dpi <= 144 && l.EffectiveDPI != dpi {
				t.Fatalf("%s: expected native EffectiveDPI=%d without downscaling, got %d (work=%+v outer=%dx%d)",
					tag, dpi, l.EffectiveDPI, work, l.OuterWidth, l.OuterHeight)
			}
			if l.OuterWidth > work.Width() || l.OuterHeight > work.Height() {
				t.Fatalf("%s: outer window %dx%d exceeds work area %dx%d",
					tag, l.OuterWidth, l.OuterHeight, work.Width(), work.Height())
			}
			winRect := LayoutRect{
				Left:   l.WindowX,
				Top:    l.WindowY,
				Right:  l.WindowX + l.OuterWidth,
				Bottom: l.WindowY + l.OuterHeight,
			}
			if !work.Contains(winRect) {
				t.Fatalf("%s: window rect %+v escapes work area %+v", tag, winRect, work)
			}

			client := LayoutRect{Left: 0, Top: 0, Right: l.ClientWidth, Bottom: l.ClientHeight}
			topLevel := []namedRect{
				{"HeaderTitle", l.HeaderTitle},
				{"StatusLine", l.StatusLine},
				{"AgentStatusLine", l.AgentStatusLine},
				{"CodeCardBox", l.CodeCardBox},
				{"BtnCopyCode", l.BtnCopyCode},
				{"BtnRefreshCode", l.BtnRefreshCode},
				{"QRCardBox", l.QRCardBox},
				{"BtnToggleLegacy", l.BtnToggleLegacy},
				{"BtnCopyLegacy", l.BtnCopyLegacy},
				{"RelayCardBox", l.RelayCardBox},
				{"BtnRestartAdmin", l.BtnRestartAdmin},
				{"ScopeNote", l.ScopeNote},
			}
			assertNoOverlap(t, tag+"/topLevel", topLevel)
			for _, it := range topLevel {
				if !client.Contains(it.rect) {
					t.Fatalf("%s: %s %+v escapes client %+v", tag, it.name, it.rect, client)
				}
			}

			codeInner := []namedRect{
				{"CodeCardTitle", l.CodeCardTitle},
				{"CodeDigits", l.CodeDigits},
				{"CodeCountdown", l.CodeCountdown},
			}
			assertNoOverlap(t, tag+"/codeCard", codeInner)
			for _, it := range codeInner {
				if !l.CodeCardBox.Contains(it.rect) {
					t.Fatalf("%s: %s %+v escapes CodeCardBox %+v", tag, it.name, it.rect, l.CodeCardBox)
				}
			}

			qrInner := []namedRect{
				{"QRPrompt", l.QRPrompt},
				{"QRBitmap", l.QRBitmap},
				{"LegacyLabel", l.LegacyLabel},
			}
			assertNoOverlap(t, tag+"/qrCard", qrInner)
			for _, it := range qrInner {
				if !l.QRCardBox.Contains(it.rect) {
					t.Fatalf("%s: %s %+v escapes QRCardBox %+v", tag, it.name, it.rect, l.QRCardBox)
				}
			}
			if l.LegacyLabel.Top-l.QRBitmap.Bottom < ScaleDIP(10, l.EffectiveDPI) {
				t.Fatalf("%s: scaled LegacyLabel gap too small: %d", tag, l.LegacyLabel.Top-l.QRBitmap.Bottom)
			}

			relayInner := []namedRect{
				{"RelaySectionLabel", l.RelaySectionLabel},
				{"EditRelayURL", l.EditRelayURL},
				{"BtnApplyRelay", l.BtnApplyRelay},
				{"BtnResetRelay", l.BtnResetRelay},
				{"RelayStatusLine", l.RelayStatusLine},
			}
			assertNoOverlap(t, tag+"/relayCard", relayInner)
			for _, it := range relayInner {
				if !l.RelayCardBox.Contains(it.rect) {
					t.Fatalf("%s: %s %+v escapes RelayCardBox %+v", tag, it.name, it.rect, l.RelayCardBox)
				}
			}
		}
	}
}

func TestTextFitsAcrossLocalesAndDPIs(t *testing.T) {
	dpis := []int32{96, 120, 144, 168, 192}
	locales := []Locale{LocaleZH, LocaleEN}

	for _, loc := range locales {
		str := StringsFor(loc)
		for _, dpi := range dpis {
			work := LayoutRect{Left: 0, Top: 0, Right: 2560, Bottom: 1380}
			l := ComputeCardLayout(dpi, work, ScaleDIP(16, dpi), ScaleDIP(39, dpi))
			tag := fmt.Sprintf("%s@%ddpi", loc, dpi)

			// Buttons must fit text horizontally plus Win32 push-button padding.
			pad := ScaleDIP(16, l.EffectiveDPI)
			buttons := []struct {
				name string
				text string
				rect LayoutRect
			}{
				{"BtnCopyCode", str.BtnCopyCode, l.BtnCopyCode},
				{"BtnRefreshCode", str.BtnRefreshCode, l.BtnRefreshCode},
				{"BtnShowLegacy", str.BtnShowLegacy, l.BtnToggleLegacy},
				{"BtnHideLegacy", str.BtnHideLegacy, l.BtnToggleLegacy},
				{"BtnCopyLegacy", str.BtnCopyLegacy, l.BtnCopyLegacy},
				{"BtnApplyRelay", str.BtnApplyRelay, l.BtnApplyRelay},
				{"BtnDefaultRelay", str.BtnDefaultRelay, l.BtnResetRelay},
				{"BtnCopiedCode", str.BtnCopied, l.BtnCopyCode},
				{"BtnCopiedLegacy", str.BtnCopied, l.BtnCopyLegacy},
				{"BtnRestartAdmin", str.BtnRestartAdmin, l.BtnRestartAdmin},
				{"BtnAlreadyAdmin", str.BtnAlreadyAdmin, l.BtnRestartAdmin},
			}
			for _, b := range buttons {
				needW := estimateTextWidthPx(b.text, l.Fonts.Button) + pad
				if needW > b.rect.Width() {
					t.Fatalf("%s: button %s (%q) needs ~%dpx, rect width is %dpx",
						tag, b.name, b.text, needW, b.rect.Width())
				}
			}

			// Single-line header title check.
			if needW := estimateTextWidthPx(str.HeaderTitle, l.Fonts.Title); needW > l.HeaderTitle.Width() {
				t.Fatalf("%s: HeaderTitle %q needs ~%dpx, rect width %dpx", tag, str.HeaderTitle, needW, l.HeaderTitle.Width())
			}
			if l.HeaderTitle.Height() < l.Fonts.Title+ScaleDIP(12, l.EffectiveDPI) {
				t.Fatalf("%s: HeaderTitle height %dpx too short for font %dpx", tag, l.HeaderTitle.Height(), l.Fonts.Title)
			}

			// Wrapped multi-line label checks.
			wrapped := []struct {
				name     string
				text     string
				rect     LayoutRect
				fontSize int32
				lineMult float64
			}{
				{"QRPrompt", str.QRPrompt, l.QRPrompt, l.Fonts.Body, 1.32},
				{"LegacyShownFmt", fmt.Sprintf(str.LegacyShownFmt, "Tp8xQm2K", 5900), l.LegacyLabel, l.Fonts.SmallBold, 1.32},
				{"LegacyHiddenHint", str.LegacyHiddenHint, l.LegacyLabel, l.Fonts.Small, 1.32},
				{"ScopeNote", str.ScopeNote, l.ScopeNote, l.Fonts.Footnote, 1.32},
			}
			for _, item := range wrapped {
				lines := estimateWrappedLines(item.text, item.rect.Width(), item.fontSize)
				needH := int32(float64(lines) * float64(item.fontSize) * item.lineMult)
				if needH > item.rect.Height() {
					t.Fatalf("%s: %s (%d lines) needs ~%dpx height, rect height is %dpx (text=%q)",
						tag, item.name, lines, needH, item.rect.Height(), item.text)
				}
			}
		}
	}
}

func TestFontFamilyForLocale(t *testing.T) {
	if got := FontFamilyForLocale(LocaleZH); got != "Microsoft YaHei UI" {
		t.Fatalf("LocaleZH font = %q, want Microsoft YaHei UI", got)
	}
	if got := FontFamilyForLocale(LocaleEN); got != "Segoe UI" {
		t.Fatalf("LocaleEN font = %q, want Segoe UI", got)
	}
}

func TestDiffSnapshots(t *testing.T) {
	base := StateSnapshot{
		HostName:       "WIN-PC",
		LANIP:          "192.168.31.237",
		RFBPort:        5900,
		CompanionPort:  5910,
		RelayURL:       "https://tapdesk-relay.oldphoto-cloudflare.workers.dev/",
		RelayConnected: false,
		PairingURI:     "mactap://pair?v=2",
		RFBSecret:      "Tp8xQm2K",
		AgentReady:     true,
		Code: pairing.CodeSnapshot{
			Code:                     "212345",
			RemainingSeconds:         16,
			TotalValiditySeconds:     60,
			IsPairingEnabled:         true,
			CooldownRemainingSeconds: 0,
		},
	}

	if got := DiffSnapshots(base, base); got != SnapshotDiffNone {
		t.Fatalf("identical snapshots = %v, want SnapshotDiffNone", got)
	}

	tick := base
	tick.Code.RemainingSeconds = 15
	if got := DiffSnapshots(base, tick); got != SnapshotDiffCountdownOnly {
		t.Fatalf("countdown tick = %v, want SnapshotDiffCountdownOnly", got)
	}

	cool := base
	cool.Code.CooldownRemainingSeconds = 42
	if got := DiffSnapshots(base, cool); got != SnapshotDiffCountdownOnly {
		t.Fatalf("cooldown tick = %v, want SnapshotDiffCountdownOnly", got)
	}

	for name, mutate := range map[string]func(*StateSnapshot){
		"code":           func(s *StateSnapshot) { s.Code.Code = "999888" },
		"relayConnected": func(s *StateSnapshot) { s.RelayConnected = true },
		"relayURL":       func(s *StateSnapshot) { s.RelayURL = "https://relay.example.com/" },
		"lanIP":          func(s *StateSnapshot) { s.LANIP = "192.168.31.240" },
		"rateLimited":    func(s *StateSnapshot) { s.Code.IsRateLimited = true },
		"agentReady":     func(s *StateSnapshot) { s.AgentReady = false },
		"startAtLogin":   func(s *StateSnapshot) { s.StartAtLogin = true },
		"isElevated":     func(s *StateSnapshot) { s.IsElevated = true },
	} {
		next := base
		mutate(&next)
		if got := DiffSnapshots(base, next); got != SnapshotDiffFull {
			t.Fatalf("%s mutation = %v, want SnapshotDiffFull", name, got)
		}
	}
}
