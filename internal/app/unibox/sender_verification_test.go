package unibox

import (
	"testing"

	"github.com/warmbly/warmbly/internal/app/replyclassify"
	"github.com/warmbly/warmbly/internal/models"
)

func TestDetectSenderVerification(t *testing.T) {
	msg := &models.EmailMessage{
		Folder:    models.FolderInbox,
		From:      []string{"antispam@mailinblack.com"},
		Subject:   "Demande d'authentification",
		BodyPlain: "Votre message est en attente de validation.",
	}
	rawHTML := `<p>Votre message est en attente.</p><a href="https://protect.mailinblack.com/a1/verify?id=abc">Valider</a>`

	got := detectSenderVerification(msg, rawHTML)
	if got == nil {
		t.Fatal("detectSenderVerification() = nil, want non-nil")
	}
	if got.Provider != replyclassify.VerificationProviderMailinblack {
		t.Errorf("Provider = %q, want %q", got.Provider, replyclassify.VerificationProviderMailinblack)
	}
	if got.URL != "https://protect.mailinblack.com/a1/verify?id=abc" {
		t.Errorf("URL = %q", got.URL)
	}
}

func TestDetectSenderVerificationIgnoresHumanReplyQuotingGatewayHTML(t *testing.T) {
	msg := &models.EmailMessage{
		Folder:    models.FolderInbox,
		From:      []string{"alice@prospect.example"},
		Subject:   "Re: Intro",
		BodyPlain: "Happy to confirm Tuesday at 10am.",
	}
	rawHTML := `<p>Happy to confirm Tuesday at 10am.</p><blockquote><a href="https://protect.mailinblack.com/a1/verify?id=old">Valider</a></blockquote>`

	if got := detectSenderVerification(msg, rawHTML); got != nil {
		t.Errorf("detectSenderVerification() = %+v, want nil for human reply quoting gateway HTML", got)
	}
	if got := detectSenderVerification(nil, rawHTML); got != nil {
		t.Errorf("detectSenderVerification(nil) = %+v, want nil", got)
	}
}
