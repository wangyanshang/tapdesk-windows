package ui

// Pure-Go layout constants, DPI scaling, work-area clamping, and snapshot diffing
// for the native Win32 Pairing Card window. No build tags so layout invariants are
// unit-tested on every platform (darwin, linux, windows).
const (
	DesignClientWidth  int32 = 480
	DesignClientHeight int32 = 632
	BaseDPI            int32 = 96
	MinEffectiveDPI    int32 = 72
)

// LayoutRect represents an axis-aligned pixel or DIP rectangle (Right/Bottom exclusive).
type LayoutRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

// Width returns the rectangle width in pixels/DIPs.
func (r LayoutRect) Width() int32 {
	return r.Right - r.Left
}

// Height returns the rectangle height in pixels/DIPs.
func (r LayoutRect) Height() int32 {
	return r.Bottom - r.Top
}

// Overlaps reports whether r and other share any positive area.
func (r LayoutRect) Overlaps(other LayoutRect) bool {
	return r.Left < other.Right && other.Left < r.Right &&
		r.Top < other.Bottom && other.Top < r.Bottom
}

// Contains reports whether inner lies completely inside r (edges may touch).
func (r LayoutRect) Contains(inner LayoutRect) bool {
	return inner.Left >= r.Left && inner.Top >= r.Top &&
		inner.Right <= r.Right && inner.Bottom <= r.Bottom
}

// FontHeights stores positive pixel em-heights for each UI text role.
// Win32 CreateFontW negates these values (-px) for explicit DIP sizing.
type FontHeights struct {
	Title     int32
	Subtitle  int32
	Code      int32
	Body      int32
	SmallBold int32
	Small     int32
	Footnote  int32
	Button    int32
}

// FontFamilyForLocale returns the crisp native Windows font family for locale.
// Using Microsoft YaHei UI for Chinese avoids Segoe UI CJK font-linking cell inflation.
func FontFamilyForLocale(locale Locale) string {
	if locale == LocaleZH {
		return "Microsoft YaHei UI"
	}
	return "Segoe UI"
}

// CardLayout holds the fully resolved coordinates and font sizes for the Pairing Card.
type CardLayout struct {
	RequestedDPI int32
	EffectiveDPI int32
	ClientWidth  int32
	ClientHeight int32
	OuterWidth   int32
	OuterHeight  int32
	WindowX      int32
	WindowY      int32
	CornerRadius int32
	Fonts        FontHeights

	HeaderTitle     LayoutRect
	StatusLine      LayoutRect
	AgentStatusLine LayoutRect

	CodeCardBox    LayoutRect
	CodeCardTitle  LayoutRect
	CodeDigits     LayoutRect
	CodeCountdown  LayoutRect
	BtnCopyCode    LayoutRect
	BtnRefreshCode LayoutRect

	QRCardBox       LayoutRect
	QRPrompt        LayoutRect
	QRBitmap        LayoutRect
	LegacyLabel     LayoutRect
	BtnToggleLegacy LayoutRect
	BtnCopyLegacy   LayoutRect

	RelayCardBox      LayoutRect
	RelaySectionLabel LayoutRect
	EditRelayURL      LayoutRect
	BtnApplyRelay     LayoutRect
	BtnResetRelay     LayoutRect
	RelayStatusLine   LayoutRect

	BtnRestartAdmin LayoutRect
	ScopeNote       LayoutRect
}

// DIPCardLayout returns the canonical 96-DPI (100%) design-space layout.
// Every text, QR, and button rect is strictly disjoint with explicit vertical spacing:
//   - HeaderTitle height = 40 DIP (>= 40)
//   - QRPrompt height = 36 DIP (>= 36, rendered with DT_WORDBREAK)
//   - LegacyLabel sits 12 DIP below QRBitmap bottom (380 - 368 = 12), height = 36 DIP (>= 36)
//   - BtnResetRelay width = 88 DIP (>= 86)
func DIPCardLayout() CardLayout {
	return CardLayout{
		RequestedDPI: BaseDPI,
		EffectiveDPI: BaseDPI,
		ClientWidth:  DesignClientWidth,
		ClientHeight: DesignClientHeight,
		OuterWidth:   DesignClientWidth,
		OuterHeight:  DesignClientHeight,
		CornerRadius: 12,
		Fonts: FontHeights{
			Title:     22,
			Subtitle:  13,
			Code:      30,
			Body:      12,
			SmallBold: 12,
			Small:     12,
			Footnote:  11,
			Button:    13,
		},

		HeaderTitle:     LayoutRect{Left: 20, Top: 8, Right: 460, Bottom: 48},
		StatusLine:      LayoutRect{Left: 20, Top: 48, Right: 460, Bottom: 66},
		AgentStatusLine: LayoutRect{Left: 20, Top: 66, Right: 460, Bottom: 83},

		CodeCardBox:    LayoutRect{Left: 20, Top: 87, Right: 460, Bottom: 153},
		CodeCardTitle:  LayoutRect{Left: 34, Top: 91, Right: 446, Bottom: 109},
		CodeDigits:     LayoutRect{Left: 34, Top: 109, Right: 280, Bottom: 149},
		CodeCountdown:  LayoutRect{Left: 286, Top: 115, Right: 446, Bottom: 143},
		BtnCopyCode:    LayoutRect{Left: 20, Top: 158, Right: 235, Bottom: 186},
		BtnRefreshCode: LayoutRect{Left: 245, Top: 158, Right: 460, Bottom: 186},

		QRCardBox:       LayoutRect{Left: 20, Top: 191, Right: 460, Bottom: 421},
		QRPrompt:        LayoutRect{Left: 32, Top: 196, Right: 448, Bottom: 232},
		QRBitmap:        LayoutRect{Left: 174, Top: 236, Right: 306, Bottom: 368},
		LegacyLabel:     LayoutRect{Left: 32, Top: 380, Right: 448, Bottom: 416},
		BtnToggleLegacy: LayoutRect{Left: 20, Top: 426, Right: 300, Bottom: 454},
		BtnCopyLegacy:   LayoutRect{Left: 310, Top: 426, Right: 460, Bottom: 454},

		RelayCardBox:      LayoutRect{Left: 20, Top: 459, Right: 460, Bottom: 531},
		RelaySectionLabel: LayoutRect{Left: 32, Top: 463, Right: 448, Bottom: 480},
		EditRelayURL:      LayoutRect{Left: 32, Top: 482, Right: 284, Bottom: 508},
		BtnApplyRelay:     LayoutRect{Left: 290, Top: 482, Right: 354, Bottom: 508},
		BtnResetRelay:     LayoutRect{Left: 360, Top: 482, Right: 448, Bottom: 508},
		RelayStatusLine:   LayoutRect{Left: 32, Top: 510, Right: 448, Bottom: 527},

		BtnRestartAdmin: LayoutRect{Left: 20, Top: 536, Right: 460, Bottom: 564},
		ScopeNote:       LayoutRect{Left: 20, Top: 569, Right: 460, Bottom: 626},
	}
}

// ScaleDIP scales a 96-DPI design coordinate monotonically to dpi using nearest rounding.
// Because the mapping x -> floor((x*dpi + 48)/96) is non-decreasing, disjoint DIP rects
// remain strictly disjoint at every DPI >= 72.
func ScaleDIP(dip, dpi int32) int32 {
	return int32((int64(dip)*int64(dpi) + int64(BaseDPI/2)) / int64(BaseDPI))
}

func scaleRect(r LayoutRect, dpi int32) LayoutRect {
	return LayoutRect{
		Left:   ScaleDIP(r.Left, dpi),
		Top:    ScaleDIP(r.Top, dpi),
		Right:  ScaleDIP(r.Right, dpi),
		Bottom: ScaleDIP(r.Bottom, dpi),
	}
}

func scaleFont(dip, dpi int32) int32 {
	h := ScaleDIP(dip, dpi)
	if h < 9 {
		return 9
	}
	return h
}

// ClampWindowOrigin keeps an outer window rectangle inside workArea whenever possible.
func ClampWindowOrigin(desiredX, desiredY, outerW, outerH int32, workArea LayoutRect) (int32, int32) {
	if workArea.Width() <= 0 || workArea.Height() <= 0 {
		return desiredX, desiredY
	}
	maxX := workArea.Right - outerW
	if maxX < workArea.Left {
		maxX = workArea.Left
	}
	maxY := workArea.Bottom - outerH
	if maxY < workArea.Top {
		maxY = workArea.Top
	}
	x := desiredX
	if x < workArea.Left {
		x = workArea.Left
	} else if x > maxX {
		x = maxX
	}
	y := desiredY
	if y < workArea.Top {
		y = workArea.Top
	} else if y > maxY {
		y = maxY
	}
	return x, y
}

// ComputeCardLayout resolves a DPI-scaled Pairing Card layout clamped inside workArea.
// nonClientW and nonClientH are the outer window frame deltas obtained from
// AdjustWindowRectExForDpi (or AdjustWindowRectEx fallback).
func ComputeCardLayout(requestedDPI int32, workArea LayoutRect, nonClientW, nonClientH int32) CardLayout {
	if requestedDPI < BaseDPI {
		requestedDPI = BaseDPI
	}
	if nonClientW < 0 {
		nonClientW = 0
	}
	if nonClientH < 0 {
		nonClientH = 0
	}

	effDPI := requestedDPI
	if workArea.Width() > 0 && workArea.Height() > 0 {
		outerW := ScaleDIP(DesignClientWidth, effDPI) + nonClientW
		outerH := ScaleDIP(DesignClientHeight, effDPI) + nonClientH
		if outerW > workArea.Width() || outerH > workArea.Height() {
			availW := workArea.Width() - nonClientW
			availH := workArea.Height() - nonClientH
			if availW < 1 {
				availW = 1
			}
			if availH < 1 {
				availH = 1
			}
			dpiByW := int32((int64(BaseDPI) * int64(availW)) / int64(DesignClientWidth))
			dpiByH := int32((int64(BaseDPI) * int64(availH)) / int64(DesignClientHeight))
			cand := dpiByW
			if dpiByH < cand {
				cand = dpiByH
			}
			if cand < effDPI {
				effDPI = cand
			}
			for effDPI > MinEffectiveDPI &&
				(ScaleDIP(DesignClientWidth, effDPI)+nonClientW > workArea.Width() ||
					ScaleDIP(DesignClientHeight, effDPI)+nonClientH > workArea.Height()) {
				effDPI--
			}
			if effDPI < MinEffectiveDPI {
				effDPI = MinEffectiveDPI
			}
		}
	}

	dip := DIPCardLayout()
	out := CardLayout{
		RequestedDPI: requestedDPI,
		EffectiveDPI: effDPI,
		ClientWidth:  ScaleDIP(dip.ClientWidth, effDPI),
		ClientHeight: ScaleDIP(dip.ClientHeight, effDPI),
		CornerRadius: ScaleDIP(dip.CornerRadius, effDPI),
		Fonts: FontHeights{
			Title:     scaleFont(dip.Fonts.Title, effDPI),
			Subtitle:  scaleFont(dip.Fonts.Subtitle, effDPI),
			Code:      scaleFont(dip.Fonts.Code, effDPI),
			Body:      scaleFont(dip.Fonts.Body, effDPI),
			SmallBold: scaleFont(dip.Fonts.SmallBold, effDPI),
			Small:     scaleFont(dip.Fonts.Small, effDPI),
			Footnote:  scaleFont(dip.Fonts.Footnote, effDPI),
			Button:    scaleFont(dip.Fonts.Button, effDPI),
		},

		HeaderTitle:     scaleRect(dip.HeaderTitle, effDPI),
		StatusLine:      scaleRect(dip.StatusLine, effDPI),
		AgentStatusLine: scaleRect(dip.AgentStatusLine, effDPI),

		CodeCardBox:    scaleRect(dip.CodeCardBox, effDPI),
		CodeCardTitle:  scaleRect(dip.CodeCardTitle, effDPI),
		CodeDigits:     scaleRect(dip.CodeDigits, effDPI),
		CodeCountdown:  scaleRect(dip.CodeCountdown, effDPI),
		BtnCopyCode:    scaleRect(dip.BtnCopyCode, effDPI),
		BtnRefreshCode: scaleRect(dip.BtnRefreshCode, effDPI),

		QRCardBox:       scaleRect(dip.QRCardBox, effDPI),
		QRPrompt:        scaleRect(dip.QRPrompt, effDPI),
		QRBitmap:        scaleRect(dip.QRBitmap, effDPI),
		LegacyLabel:     scaleRect(dip.LegacyLabel, effDPI),
		BtnToggleLegacy: scaleRect(dip.BtnToggleLegacy, effDPI),
		BtnCopyLegacy:   scaleRect(dip.BtnCopyLegacy, effDPI),

		RelayCardBox:      scaleRect(dip.RelayCardBox, effDPI),
		RelaySectionLabel: scaleRect(dip.RelaySectionLabel, effDPI),
		EditRelayURL:      scaleRect(dip.EditRelayURL, effDPI),
		BtnApplyRelay:     scaleRect(dip.BtnApplyRelay, effDPI),
		BtnResetRelay:     scaleRect(dip.BtnResetRelay, effDPI),
		RelayStatusLine:   scaleRect(dip.RelayStatusLine, effDPI),

		BtnRestartAdmin: scaleRect(dip.BtnRestartAdmin, effDPI),
		ScopeNote:       scaleRect(dip.ScopeNote, effDPI),
	}
	out.OuterWidth = out.ClientWidth + nonClientW
	out.OuterHeight = out.ClientHeight + nonClientH

	if workArea.Width() > 0 && workArea.Height() > 0 {
		desiredX := workArea.Left + (workArea.Width()-out.OuterWidth)/2
		desiredY := workArea.Top + (workArea.Height()-out.OuterHeight)/2
		out.WindowX, out.WindowY = ClampWindowOrigin(desiredX, desiredY, out.OuterWidth, out.OuterHeight, workArea)
	}
	return out
}

// SnapshotDiff classifies UI state changes to avoid unnecessary full-window repaints on 1 Hz ticks.
type SnapshotDiff int

const (
	SnapshotDiffNone SnapshotDiff = iota
	SnapshotDiffCountdownOnly
	SnapshotDiffFull
)

// DiffSnapshots compares prev and next UI snapshots.
// When only the pairing code countdown seconds advance, it returns SnapshotDiffCountdownOnly
// so the Win32 window invalidates strictly the countdown rect with bErase=0.
func DiffSnapshots(prev, next StateSnapshot) SnapshotDiff {
	if prev.HostName != next.HostName ||
		prev.LANIP != next.LANIP ||
		prev.TailscaleIP != next.TailscaleIP ||
		prev.RFBPort != next.RFBPort ||
		prev.CompanionPort != next.CompanionPort ||
		prev.RelayURL != next.RelayURL ||
		prev.RelayOverriddenByEnv != next.RelayOverriddenByEnv ||
		prev.RelayConnected != next.RelayConnected ||
		prev.PreventSleep != next.PreventSleep ||
		prev.StartAtLogin != next.StartAtLogin ||
		prev.PairingURI != next.PairingURI ||
		prev.RFBSecret != next.RFBSecret ||
		prev.CaptureBackend != next.CaptureBackend ||
		prev.AgentReady != next.AgentReady ||
		prev.DetectedCLICount != next.DetectedCLICount ||
		prev.IsElevated != next.IsElevated ||
		prev.Code.Code != next.Code.Code ||
		prev.Code.IsPairingEnabled != next.Code.IsPairingEnabled ||
		prev.Code.IsRateLimited != next.Code.IsRateLimited ||
		prev.Code.TotalValiditySeconds != next.Code.TotalValiditySeconds ||
		prev.Code.FailedAttemptsInWindow != next.Code.FailedAttemptsInWindow {
		return SnapshotDiffFull
	}
	if prev.Code.RemainingSeconds != next.Code.RemainingSeconds ||
		prev.Code.CooldownRemainingSeconds != next.Code.CooldownRemainingSeconds {
		return SnapshotDiffCountdownOnly
	}
	return SnapshotDiffNone
}
