package core

import (
	"strings"
	"sync/atomic"
)

const (
	LangZhCN = "zh-CN"
	LangEnUS = "en-US"
)

var activeLang atomic.Int32 // 0 = zh-CN (default), 1 = en-US

// SetLanguage configures the runtime language used for newly emitted backend logs,
// field descriptions, and error messages. Defaults to LangZhCN.
func SetLanguage(lang string) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "en", "en-us", "en_us":
		activeLang.Store(1)
	default:
		activeLang.Store(0)
	}
}

// GetLanguage returns the active backend language tag (LangZhCN or LangEnUS).
func GetLanguage() string {
	if activeLang.Load() == 1 {
		return LangEnUS
	}
	return LangZhCN
}

// IsEnglish reports whether the active backend language is English.
func IsEnglish() bool {
	return activeLang.Load() == 1
}

// Tr returns en when the active backend language is English, otherwise zh.
func Tr(zh, en string) string {
	if activeLang.Load() == 1 {
		return en
	}
	return zh
}
