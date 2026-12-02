package replyclassify

import (
	"strings"
	"testing"
)

func TestDetectSenderVerificationGateways(t *testing.T) {
	tests := []struct {
		name         string
		in           Input
		wantMatch    bool
		wantProvider string
		wantURL      string
	}{
		{
			name: "Mailinblack French challenge via header and plain link",
			in: Input{
				Headers: map[string][]string{
					"From":           {"antispam@mailinblack.com"},
					"X-Mailinblack":  {"invitation"},
					"Auto-Submitted": {"auto-replied"},
				},
				Subject:  "Demande d'authentification / Authentication request",
				BodyText: "Votre email est en attente. Veuillez cliquer sur le lien suivant pour prouver que vous êtes humain : https://protect.mailinblack.com/invitation?token=abc123",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderMailinblack,
			wantURL:      "https://protect.mailinblack.com/invitation?token=abc123",
		},
		{
			name: "Mailinblack HTML-only verification button skips marketing homepage",
			in: Input{
				Headers: map[string][]string{
					"From": {"Jean Dupont <antispam@mailinblack.fr>"},
				},
				Subject:  "Re: Proposition",
				BodyText: "Votre message est en attente de validation. Cliquez sur le bouton ci-dessous.",
				BodyHTML: `<p>Votre message est en attente.</p>
					<a href="https://protect.mailinblack.com/a1/verify?id=xyz-987&amp;lang=fr">Je ne suis pas un robot</a>
					<footer><a href="https://www.mailinblack.com/">Mailinblack</a></footer>`,
			},
			wantMatch:    true,
			wantProvider: VerificationProviderMailinblack,
			wantURL:      "https://protect.mailinblack.com/a1/verify?id=xyz-987&lang=fr",
		},
		{
			name: "Altospam challenge header",
			in: Input{
				Headers: map[string][]string{
					"From":       {"noreply@altospam.com"},
					"X-Altospam": {"challenge-hold"},
				},
				Subject:  "Validation de votre email",
				BodyText: "Pour que votre email soit transmis, validez votre adresse : https://auth.altospam.com/confirm?key=998877",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderAltospam,
			wantURL:      "https://auth.altospam.com/confirm?key=998877",
		},
		{
			name: "Boxbe dedicated notice header",
			in: Input{
				Headers: map[string][]string{
					"From":           {"notices@boxbe.com"},
					"X-Boxbe-Notice": {"1"},
				},
				Subject:  "Please add yourself to my guest list",
				BodyText: "Boxbe is protecting my inbox. Click here to add you to my guest list: https://www.boxbe.com/confirmation?tc=12345",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderBoxbe,
			wantURL:      "https://www.boxbe.com/confirmation?tc=12345",
		},
		{
			name: "SpamArrest sender domain and verification link",
			in: Input{
				Headers: map[string][]string{
					"From": {"verify@spamarrest.com"},
				},
				Subject:  "Re: Quick question",
				BodyText: "Your email is being held until you verify that you are a real person: https://spamarrest.com/a1?id=556677",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderSpamArrest,
			wantURL:      "https://spamarrest.com/a1?id=556677",
		},
		{
			name: "Cleanmail domain challenge",
			in: Input{
				Headers: map[string][]string{
					"From": {"challenge@cleanmail.ch"},
				},
				Subject:  "Absender-Verifizierung",
				BodyText: "Ihre E-Mail wurde zurückgehalten. Bitte bestätigen Sie, dass Sie ein Mensch sind: https://verify.cleanmail.ch/release?token=de123",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderCleanmail,
			wantURL:      "https://verify.cleanmail.ch/release?token=de123",
		},
		{
			name: "Generic challenge-response gateway with Auto-Submitted",
			in: Input{
				Headers: map[string][]string{
					"From":           {"antispam@corp.example"},
					"Auto-Submitted": {"auto-replied"},
				},
				Subject:  "Sender verification required",
				BodyText: "Your message is being held before your message can be delivered. Please verify you are human at https://gateway.corp.example/verify?ticket=42.",
			},
			wantMatch:    true,
			wantProvider: VerificationProviderGeneric,
			wantURL:      "https://gateway.corp.example/verify?ticket=42",
		},
		{
			name: "Benign Altospam clean header on human reply is NOT sender verification",
			in: Input{
				Headers: map[string][]string{
					"From":       {"alice@prospect.example"},
					"X-Altospam": {"clean"},
				},
				Subject:  "Re: Intro",
				BodyText: "Thanks! Let's confirm Tuesday at 10am.",
			},
			wantMatch: false,
		},
		{
			name: "Human reply quoting an earlier Mailinblack challenge in plain text and HTML is NOT sender verification",
			in: Input{
				Headers: map[string][]string{
					"From": {"alice@prospect.example"},
				},
				Subject: "Re: Intro",
				BodyText: "Sounds great, let's confirm Tuesday at 2pm.\n\n" +
					"On Mon, Jan 1, 2026 at 9:00 AM antispam@mailinblack.com wrote:\n" +
					"> Votre email est en attente. https://protect.mailinblack.com/invitation?token=old",
				BodyHTML: `<p>Sounds great, let's confirm Tuesday at 2pm.</p>
					<div class="gmail_quote">
						<blockquote>Votre email est en attente. <a href="https://protect.mailinblack.com/invitation?token=old">Verify</a></blockquote>
					</div>`,
			},
			wantMatch: false,
		},
		{
			name: "Delivery failure bounce is NOT sender verification",
			in: Input{
				Headers: map[string][]string{
					"From":         {"MAILER-DAEMON@mx.example"},
					"Content-Type": {"multipart/report; report-type=delivery-status"},
				},
				Subject:  "Undelivered Mail Returned to Sender",
				BodyText: "Your message could not be delivered. 550 5.1.1 User unknown.",
			},
			wantMatch: false,
		},
		{
			name: "Human discussing spam filters is NOT sender verification",
			in: Input{
				Headers: map[string][]string{
					"From": {"bob@company.example"},
				},
				Subject:  "Re: Security stack",
				BodyText: "We use an anti-spam filter internally, happy to talk next week.",
			},
			wantMatch: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DetectSenderVerification(tc.in)
			if ok != tc.wantMatch {
				t.Fatalf("DetectSenderVerification() ok = %v (got %+v), want %v", ok, got, tc.wantMatch)
			}
			if !tc.wantMatch {
				return
			}
			if got.Provider != tc.wantProvider {
				t.Errorf("Provider = %q, want %q", got.Provider, tc.wantProvider)
			}
			if got.URL != tc.wantURL {
				t.Errorf("URL = %q, want %q", got.URL, tc.wantURL)
			}
		})
	}
}

func TestClassifySenderVerificationPrecedesGenericAutoReply(t *testing.T) {
	res := Classify(Input{
		Headers: map[string][]string{
			"From":           {"antispam@mailinblack.com"},
			"Auto-Submitted": {"auto-replied"},
			"Precedence":     {"auto_reply"},
		},
		Subject:  "Demande d'authentification",
		BodyText: "Votre email est en attente. Confirmer que vous êtes humain : https://protect.mailinblack.com/invitation?token=tok1",
	})
	if res.Class != ClassSenderVerification {
		t.Fatalf("Class = %q, want %q", res.Class, ClassSenderVerification)
	}
	if res.Source != SourceHeader {
		t.Errorf("Source = %q, want %q", res.Source, SourceHeader)
	}
	if !IsAutomated(res.Class) {
		t.Errorf("IsAutomated(%q) = false, want true", res.Class)
	}
	if res.VerificationProvider != VerificationProviderMailinblack {
		t.Errorf("VerificationProvider = %q, want %q", res.VerificationProvider, VerificationProviderMailinblack)
	}
	if res.VerificationURL != "https://protect.mailinblack.com/invitation?token=tok1" {
		t.Errorf("VerificationURL = %q", res.VerificationURL)
	}
}

func TestSanitizeVerificationURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"valid https", "https://protect.mailinblack.com/invitation?token=abc", "https://protect.mailinblack.com/invitation?token=abc"},
		{"valid http strips punctuation", "<http://auth.altospam.com/verify?id=1>.", "http://auth.altospam.com/verify?id=1"},
		{"reject javascript scheme", "javascript:alert(1)", ""},
		{"reject data scheme", "data:text/html,<script>alert(1)</script>", ""},
		{"reject mailto scheme", "mailto:verify@example.com", ""},
		{"reject ftp scheme", "ftp://files.example.com/verify", ""},
		{"reject embedded credentials", "https://user:pass@protect.mailinblack.com/verify", ""},
		{"reject localhost", "http://localhost/verify", ""},
		{"reject dot-local", "https://gateway.local/verify", ""},
		{"reject loopback ipv4", "http://127.0.0.1/verify", ""},
		{"reject private ipv4", "http://10.0.0.5/verify", ""},
		{"reject metadata ipv4", "http://169.254.169.254/latest/meta-data/", ""},
		{"reject ipv6 loopback", "http://[::1]/verify", ""},
		{"reject ipv4-mapped ipv6 loopback", "http://[::ffff:127.0.0.1]/verify", ""},
		{"reject control chars", "https://protect.mailinblack.com/verify\r\nX-Injected: 1", ""},
		{"reject too long", "https://protect.mailinblack.com/" + strings.Repeat("a", maxVerificationURLLen), ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeVerificationURL(tc.raw); got != tc.want {
				t.Errorf("SanitizeVerificationURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}
