package inboxtag

import (
	"slices"
	"testing"

	"github.com/warmbly/warmbly/internal/app/replyclassify"
)

func TestSenderVerificationDeterministicDecision(t *testing.T) {
	msg := Message{
		FromAddr: "antispam@mailinblack.com",
		Headers: map[string][]string{
			"X-Mailinblack":  {"invitation"},
			"Auto-Submitted": {"auto-replied"},
		},
		Subject:  "Demande d'authentification",
		BodyText: "Votre email est en attente. Cliquez ici pour valider : https://protect.mailinblack.com/invitation?token=abc",
	}

	facts := deterministicFacts(msg, []string{"fr", "en"})
	if facts.DeterministicKind != KindSenderVerification {
		t.Fatalf("DeterministicKind = %q, want %q", facts.DeterministicKind, KindSenderVerification)
	}
	if facts.VerificationProvider != replyclassify.VerificationProviderMailinblack {
		t.Errorf("VerificationProvider = %q, want %q", facts.VerificationProvider, replyclassify.VerificationProviderMailinblack)
	}
	if facts.VerificationURL != "https://protect.mailinblack.com/invitation?token=abc" {
		t.Errorf("VerificationURL = %q", facts.VerificationURL)
	}

	d := Decide(nil, facts)
	if d.Kind != KindSenderVerification {
		t.Fatalf("Kind = %q, want %q", d.Kind, KindSenderVerification)
	}
	if !d.Automated() {
		t.Errorf("Automated() = false, want true")
	}
	if !slices.Contains(d.Labels, "Verify sender") {
		t.Errorf("Labels = %v, want to contain %q", d.Labels, "Verify sender")
	}
	if d.VerificationURL != "https://protect.mailinblack.com/invitation?token=abc" {
		t.Errorf("Decision.VerificationURL = %q", d.VerificationURL)
	}
	if got := ReplyClassFor(d.Kind, d.Intent); got != replyclassify.ClassSenderVerification {
		t.Errorf("ReplyClassFor(%q, %q) = %q, want %q", d.Kind, d.Intent, got, replyclassify.ClassSenderVerification)
	}
}

func TestSenderVerificationSanitizesUnsafeFactsURL(t *testing.T) {
	d := Decide(nil, Facts{
		DeterministicKind:    KindSenderVerification,
		VerificationProvider: replyclassify.VerificationProviderGeneric,
		VerificationURL:      "javascript:alert(1)",
	})
	if d.VerificationURL != "" {
		t.Errorf("VerificationURL = %q, want empty string for unsafe scheme", d.VerificationURL)
	}
}
