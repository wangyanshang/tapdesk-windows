//go:build !windows

package ui

import (
	"os"
	"strings"
)

// DetectSystemLocale checks POSIX LC_ALL/LANG on non-Windows platforms, defaulting to English.
func DetectSystemLocale() Locale {
	for _, key := range []string{"LC_ALL", "LANG"} {
		val := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if strings.HasPrefix(val, "zh") {
			return LocaleZH
		}
		if val != "" {
			return LocaleEN
		}
	}
	return LocaleEN
}
