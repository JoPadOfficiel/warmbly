package jobs

import (
	"testing"

	"github.com/warmbly/warmbly/internal/app/replyclassify"
	"github.com/warmbly/warmbly/internal/infrastructure/pubsub"
	"github.com/warmbly/warmbly/internal/models"
)

func TestInboxEmailReceivedPayloadSenderVerification(t *testing.T) {
	inbox := &pubsub.EmailInboxEvent{
		EmailAccountID: "acct-1",
		MessageID:      "<msg-1@mailinblack.com>",
		ThreadID:       "thr-1",
		Subject:        "Demande d'authentification",
		From:           "antispam@mailinblack.com",
	}
	msg := &models.EmailMessageStoreData{
		Folder:   models.FolderInbox,
		Flags:    []string{"hdr:x-mailinblack=invitation"},
		FromAddr: []string{"antispam@mailinblack.com"},
		Subject:  "Demande d'authentification",
		BodyText: "Votre email est en attente. https://protect.mailinblack.com/invitation?token=tok1",
	}

	got := inboxEmailReceivedPayload(inbox, msg)
	if got["classification"] != replyclassify.ClassSenderVerification {
		t.Errorf("classification = %v, want %q", got["classification"], replyclassify.ClassSenderVerification)
	}
	if got["verification_provider"] != replyclassify.VerificationProviderMailinblack {
		t.Errorf("verification_provider = %v, want %q", got["verification_provider"], replyclassify.VerificationProviderMailinblack)
	}
	if got["verification_url"] != "https://protect.mailinblack.com/invitation?token=tok1" {
		t.Errorf("verification_url = %v", got["verification_url"])
	}
}

func TestInboxEmailReceivedPayloadIgnoresOutboundAndHumanReplies(t *testing.T) {
	inbox := &pubsub.EmailInboxEvent{
		EmailAccountID: "acct-1",
		MessageID:      "<msg-2@example.com>",
		ThreadID:       "thr-2",
		Subject:        "Re: Hello",
		From:           "alice@example.com",
	}

	sent := &models.EmailMessageStoreData{
		Folder:   models.FolderSent,
		Flags:    []string{"hdr:x-mailinblack=invitation"},
		FromAddr: []string{"antispam@mailinblack.com"},
		Subject:  "Demande d'authentification",
		BodyText: "Votre email est en attente. https://protect.mailinblack.com/invitation?token=tok1",
	}
	if got := inboxEmailReceivedPayload(inbox, sent); got["classification"] != nil {
		t.Errorf("sent folder should not carry classification, got %v", got["classification"])
	}

	human := &models.EmailMessageStoreData{
		Folder:   models.FolderInbox,
		FromAddr: []string{"alice@example.com"},
		Subject:  "Re: Hello",
		BodyText: "Sure, let's talk tomorrow.",
	}
	if got := inboxEmailReceivedPayload(inbox, human); got["classification"] != nil {
		t.Errorf("human reply should not carry classification, got %v", got["classification"])
	}
}
