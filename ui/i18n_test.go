package ui

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

func TestIsChineseLangID(t *testing.T) {
	chinese := []uint16{
		0x0004, // zh-Hans
		0x0404, // zh-TW
		0x0804, // zh-CN
		0x0C04, // zh-HK
		0x1004, // zh-SG
		0x1404, // zh-MO
		0x7C04, // zh-Hant
	}
	for _, id := range chinese {
		if !IsChineseLangID(id) {
			t.Fatalf("expected LANGID 0x%04X to be detected as Chinese", id)
		}
	}

	nonChinese := []uint16{
		0x0000, // fallback / error
		0x0409, // en-US
		0x0809, // en-GB
		0x0407, // de-DE
		0x040C, // fr-FR
		0x0411, // ja-JP
		0x0412, // ko-KR
	}
	for _, id := range nonChinese {
		if IsChineseLangID(id) {
			t.Fatalf("expected LANGID 0x%04X to default to English, not Chinese", id)
		}
	}
}

var cnWebLinkRe = regexp.MustCompile(`(?i)https?://[^\s"'<>]*\.cn\b`)

func TestEnglishStringsZeroHanAndNoWebCN(t *testing.T) {
	en := StringsFor(LocaleEN)
	v := reflect.ValueOf(en)
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		fieldName := typ.Field(i).Name
		val := v.Field(i).String()
		if strings.TrimSpace(val) == "" {
			t.Fatalf("English UI string %s is empty", fieldName)
		}
		if cnWebLinkRe.MatchString(val) {
			t.Fatalf("English UI string %s leaked regional web link: %q", fieldName, val)
		}
		for _, r := range val {
			if unicode.Is(unicode.Han, r) {
				t.Fatalf("English UI string %s leaked CJK character %q: %q", fieldName, r, val)
			}
		}
	}
	if !strings.Contains(en.WindowTitle, "1.1.4") || !strings.Contains(en.TrayTip, "1.1.4") {
		t.Fatalf("expected version 1.1.4 in English titles, got %q / %q", en.WindowTitle, en.TrayTip)
	}
	if !strings.Contains(en.ScopeNote, "Task Manager") || !strings.Contains(en.ScopeNote, "Restart as Administrator") {
		t.Fatalf("EN ScopeNote must explain elevated Task Manager restart guidance: %q", en.ScopeNote)
	}
	if !strings.Contains(strings.ToLower(en.LegacyHiddenHint), "passwordless") ||
		!strings.Contains(strings.ToLower(en.LegacyHiddenHint), "qr") ||
		!strings.Contains(strings.ToLower(en.LegacyHiddenHint), "8-char") {
		t.Fatalf("EN LegacyHiddenHint must clearly distinguish 6-digit passwordless login vs QR 8-char passcode: %q", en.LegacyHiddenHint)
	}
	if got := en.FormatAgentStatus(true, 2); !strings.Contains(got, "2") {
		t.Fatalf("unexpected EN agent status: %q", got)
	}
	if got := en.FormatAgentStatus(true, 0); !strings.Contains(got, "0") {
		t.Fatalf("unexpected EN agent zero status: %q", got)
	}
	if got := en.FormatAgentStatus(false, 0); !strings.Contains(got, "Disabled") {
		t.Fatalf("unexpected EN agent disabled status: %q", got)
	}
}

func TestChineseStringsPopulatedAndNoWebCN(t *testing.T) {
	zh := StringsFor(LocaleZH)
	if !strings.Contains(zh.WindowTitle, "1.1.4") || !strings.Contains(zh.WindowTitle, "掌控电脑") {
		t.Fatalf("unexpected ZH WindowTitle: %q", zh.WindowTitle)
	}
	if !strings.Contains(zh.ScopeNote, "任务管理器") || !strings.Contains(zh.ScopeNote, "以管理员身份重启") {
		t.Fatalf("ZH ScopeNote must explain elevated Task Manager restart guidance: %q", zh.ScopeNote)
	}
	if !strings.Contains(zh.LegacyHiddenHint, "6 位") ||
		!strings.Contains(zh.LegacyHiddenHint, "免密") ||
		!strings.Contains(zh.LegacyHiddenHint, "扫码") ||
		!strings.Contains(zh.LegacyHiddenHint, "8 位") {
		t.Fatalf("ZH LegacyHiddenHint must clearly distinguish 6-digit passwordless login vs QR 8-char passcode: %q", zh.LegacyHiddenHint)
	}
	v := reflect.ValueOf(zh)
	typ := v.Type()
	for i := 0; i < v.NumField(); i++ {
		val := v.Field(i).String()
		if strings.TrimSpace(val) == "" {
			t.Fatalf("Chinese UI string %s is empty", typ.Field(i).Name)
		}
		if cnWebLinkRe.MatchString(val) {
			t.Fatalf("Chinese UI string %s leaked regional web link: %q", typ.Field(i).Name, val)
		}
	}
	if got := zh.FormatAgentStatus(true, 3); !strings.Contains(got, "3") {
		t.Fatalf("unexpected ZH agent status: %q", got)
	}
}
