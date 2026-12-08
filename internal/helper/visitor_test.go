package helper

import (
	"regexp"
	"testing"
)

var visitorIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func TestVisitorIDFormatAndDeterminism(t *testing.T) {
	id1 := VisitorID("203.0.113.1", "Mozilla/5.0 Chrome/135.0", "en-US,en;q=0.9")
	id2 := VisitorID("203.0.113.1", "Mozilla/5.0 Chrome/135.0", "en-US,en;q=0.9")

	if !visitorIDPattern.MatchString(id1) {
		t.Fatalf("VisitorID() = %q, want 16 lowercase hex chars", id1)
	}
	if id1 != id2 {
		t.Fatalf("VisitorID() not deterministic: %q != %q", id1, id2)
	}
}

func TestVisitorIDSeparation(t *testing.T) {
	base := VisitorID("203.0.113.1", "Mozilla/5.0 Chrome/135.0", "en-US,en;q=0.9")

	if got := VisitorID("203.0.113.2", "Mozilla/5.0 Chrome/135.0", "en-US,en;q=0.9"); got == base {
		t.Errorf("different IP produced identical visitor ID %q", got)
	}
	if got := VisitorID("203.0.113.1", "Mozilla/5.0 Firefox/136.0", "en-US,en;q=0.9"); got == base {
		t.Errorf("different User-Agent produced identical visitor ID %q", got)
	}
	if got := VisitorID("203.0.113.1", "Mozilla/5.0 Chrome/135.0", "fr-FR,fr;q=0.9"); got == base {
		t.Errorf("different Accept-Language produced identical visitor ID %q", got)
	}

	empty1 := VisitorID("203.0.113.1", "", "")
	empty2 := VisitorID("203.0.113.2", "", "")
	if !visitorIDPattern.MatchString(empty1) {
		t.Fatalf("empty headers VisitorID() = %q, want 16 lowercase hex chars", empty1)
	}
	if empty1 == empty2 {
		t.Errorf("different IPs with empty headers produced identical visitor ID %q", empty1)
	}

	pipeInUA := VisitorID("203.0.113.1", "bot|en-US", "")
	splitUAAndLang := VisitorID("203.0.113.1", "bot", "en-US")
	if pipeInUA == splitUAAndLang {
		t.Errorf("delimiter collision between User-Agent and Accept-Language: %q", pipeInUA)
	}
}

func TestVisitorIDAcceptLanguageNormalization(t *testing.T) {
	want := VisitorID("203.0.113.1", "Mozilla/5.0", "en-US")
	for _, header := range []string{
		"en-US,en;q=0.9,zh-CN;q=0.8",
		"en-US",
		"  en-US ; q=0.7 , fr;q=0.5 ",
	} {
		if got := VisitorID("203.0.113.1", "Mozilla/5.0", header); got != want {
			t.Errorf("Accept-Language %q gave %q, want %q", header, got, want)
		}
	}

	emptyWant := VisitorID("203.0.113.1", "Mozilla/5.0", "")
	for _, header := range []string{"", "   ", ",en-US", ";q=0.9"} {
		if got := VisitorID("203.0.113.1", "Mozilla/5.0", header); got != emptyWant {
			t.Errorf("Accept-Language %q gave %q, want %q", header, got, emptyWant)
		}
	}

	capped := VisitorID("203.0.113.1", "Mozilla/5.0", "zh-Hans-CN-extra")
	longer := VisitorID("203.0.113.1", "Mozilla/5.0", "zh-Hans-CN-extra-long")
	other := VisitorID("203.0.113.1", "Mozilla/5.0", "zh-Hans-CN-other")
	if longer != capped {
		t.Errorf("expected 16-byte cap to match: %q != %q", longer, capped)
	}
	if other == capped {
		t.Errorf("expected distinct 16-byte language tags to differ: %q", other)
	}
}
