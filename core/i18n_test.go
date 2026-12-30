package core

import "testing"

func TestLanguageSwitchAndTr(t *testing.T) {
	orig := GetLanguage()
	defer SetLanguage(orig)

	SetLanguage(LangZhCN)
	if IsEnglish() || GetLanguage() != LangZhCN {
		t.Fatalf("expected zh-CN, got %s", GetLanguage())
	}
	if got := Tr("你好", "Hello"); got != "你好" {
		t.Fatalf("zh-CN Tr mismatch: %q", got)
	}

	SetLanguage("en-US")
	if !IsEnglish() || GetLanguage() != LangEnUS {
		t.Fatalf("expected en-US, got %s", GetLanguage())
	}
	if got := Tr("你好", "Hello"); got != "Hello" {
		t.Fatalf("en-US Tr mismatch: %q", got)
	}

	// Unknown tags safely fall back to zh-CN
	SetLanguage("fr-FR")
	if GetLanguage() != LangZhCN {
		t.Fatalf("expected fallback zh-CN, got %s", GetLanguage())
	}
}
