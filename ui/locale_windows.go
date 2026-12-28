//go:build windows

package ui

var procGetUserDefaultUILanguage = modKernel32UI.NewProc("GetUserDefaultUILanguage")

// DetectSystemLocale inspects Windows GetUserDefaultUILanguage() and returns LocaleZH
// on Chinese Windows systems (zh-*) or native English (LocaleEN) everywhere else.
func DetectSystemLocale() Locale {
	if procGetUserDefaultUILanguage.Find() != nil {
		return LocaleEN
	}
	ret, _, _ := procGetUserDefaultUILanguage.Call()
	if IsChineseLangID(uint16(ret)) {
		return LocaleZH
	}
	return LocaleEN
}
