package replyclassify

import (
	"html"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

const (
	// Provider names returned in SenderVerification.Provider / Result.VerificationProvider.
	VerificationProviderMailinblack = "mailinblack"
	VerificationProviderAltospam    = "altospam"
	VerificationProviderBoxbe       = "boxbe"
	VerificationProviderSpamArrest  = "spamarrest"
	VerificationProviderCleanmail   = "cleanmail"
	VerificationProviderGeneric     = "generic"

	maxVerificationURLLen = 2048
)

// SenderVerification holds read-only classification metadata for an anti-spam
// challenge-response message asking the sender to confirm they are human.
// Warmbly never automates or solves these challenges; the metadata exists only
// so Unibox and webhooks can show the sender a manual verification link.
type SenderVerification struct {
	Provider string
	URL      string
}

type gatewaySpec struct {
	provider string
	domains  []string
	headers  []string
	brands   []string
}

var knownVerificationGateways = []gatewaySpec{
	{
		provider: VerificationProviderMailinblack,
		domains:  []string{"mailinblack.com", "mailinblack.fr"},
		headers:  []string{"x-mailinblack", "x-mailinblack-id", "x-mib-id"},
		brands:   []string{"mailinblack"},
	},
	{
		provider: VerificationProviderAltospam,
		domains:  []string{"altospam.com", "altospam.net"},
		headers:  []string{"x-altospam"},
		brands:   []string{"altospam"},
	},
	{
		provider: VerificationProviderBoxbe,
		domains:  []string{"boxbe.com"},
		headers:  []string{"x-boxbe-notice", "x-boxbe"},
		brands:   []string{"boxbe"},
	},
	{
		provider: VerificationProviderSpamArrest,
		domains:  []string{"spamarrest.com"},
		headers:  []string{"x-spamarrest"},
		brands:   []string{"spamarrest", "spam arrest"},
	},
	{
		provider: VerificationProviderCleanmail,
		domains:  []string{"cleanmail.ch", "cleanmail.fr", "cleanmail.de"},
		headers:  []string{"x-cleanmail"},
		brands:   []string{"cleanmail"},
	},
}

// dedicatedChallengeHeaders are headers emitted exclusively by challenge-response
// verification notices (never on regular passed-through human mail).
// Stored as a slice so evaluation order is deterministic.
var dedicatedChallengeHeaders = []struct {
	header   string
	provider string
}{
	{header: "x-boxbe-notice", provider: VerificationProviderBoxbe},
	{header: "x-challenge-response", provider: VerificationProviderGeneric},
	{header: "x-tmda", provider: VerificationProviderGeneric},
}

// benignHeaderValues are gateway header values that indicate passed/clean mail
// rather than a held-message verification challenge.
var benignHeaderValues = map[string]bool{
	"ok":          true,
	"clean":       true,
	"pass":        true,
	"passed":      true,
	"ham":         true,
	"safe":        true,
	"allowed":     true,
	"whitelisted": true,
	"allowlisted": true,
	"no":          true,
	"false":       true,
	"0":           true,
	"none":        true,
	"off":         true,
}

// explicitChallengeHeaderTokens mark vendor header values that unambiguously
// identify a challenge/invitation message.
var explicitChallengeHeaderTokens = []string{
	"invitation",
	"challenge",
	"verify",
	"verif",
	"auth",
	"captcha",
	"hold",
	"pending",
	"quarantine",
	"confirm",
}

// strongChallengePhrases are unquoted subject/body phrases specific to
// anti-spam sender-verification challenges (held outreach awaiting human proof).
// Folded to lowercase ASCII via foldAccents before matching.
var strongChallengePhrases = []string{
	// English
	"your email is being held",
	"your message is being held",
	"your email has been held",
	"your message has been held",
	"held until you verify",
	"held pending verification",
	"prove you are human",
	"prove that you are human",
	"confirm you are human",
	"confirm that you are human",
	"verify you are human",
	"verify that you are human",
	"verify that you are a real person",
	"confirm that you are a real person",
	"before your message can be delivered",
	"before your email can be delivered",
	"so your message can be delivered",
	"so your email can be delivered",
	"release your message",
	"release your email",
	"sender verification",
	"verify your email address to deliver",
	"confirm your email address so your message",
	"add you to my guest list",
	"verify yourself as a legitimate sender",
	"confirm you are a legitimate sender",
	// French (Mailinblack / Altospam / corporate gateways)
	"demande d'authentification",
	"authentification de l'expediteur",
	"votre email est en attente",
	"votre e-mail est en attente",
	"votre message est en attente",
	"votre courriel est en attente",
	"message mis en attente",
	"prouver que vous etes humain",
	"prouver que vous etes un humain",
	"confirmer que vous etes humain",
	"confirmer que vous etes un humain",
	"avant que votre message ne soit transmis",
	"avant que votre email ne soit transmis",
	"pour que votre message soit transmis",
	"pour que votre email soit transmis",
	"pour que votre email soit delivre",
	"pour que votre message soit delivre",
	"valider l'envoi de votre message",
	"valider votre identite",
	"valider votre adresse",
	// German
	"absenderverifizierung",
	"absender-verifizierung",
	"ihre e-mail wurde zuruckgehalten",
	"ihre nachricht wurde zuruckgehalten",
	"bevor ihre nachricht zugestellt",
	"bevor ihre e-mail zugestellt",
	"bestatigen sie, dass sie ein mensch sind",
}

// antiSpamCues are phrases mentioning an anti-spam filter/protection system.
// Alone they are too broad (a human might discuss spam filters); they match
// only when combined with a verificationActionCue and corroboration.
var antiSpamCues = []string{
	"anti-spam",
	"antispam",
	"spam filter",
	"spam protection",
	"protecting my inbox",
	"protected against spam",
	"protege contre le spam",
	"protegee contre le spam",
	"protege sa boite",
	"protege ses emails",
	"filtre anti-spam",
	"solution anti-spam",
	"spam-schutz",
	"spamschutz",
	"challenge-response",
}

// verificationActionCues indicate the sender is asked to confirm/verify/release
// their message. Paired with a known gateway or an antiSpamCue.
var verificationActionCues = []string{
	"verify",
	"verification",
	"confirm",
	"authenticate",
	"authentication",
	"authentifier",
	"authentification",
	"valider",
	"validation",
	"verifier",
	"captcha",
	"whitelist",
	"allowlist",
	"guest list",
	"guestlist",
	"release",
	"unblock",
	"debloquer",
	"bestatigen",
	"verifizieren",
	"freigeben",
	"cliquer sur le lien",
	"click the link",
	"click below",
	"click here",
}

// DetectSenderVerification deterministically recognises an anti-spam
// sender-verification challenge (Mailinblack, Altospam, Boxbe, SpamArrest,
// Cleanmail, or generic challenge-response gateways) and extracts a safe,
// read-only http/https human-review verification link when present.
func DetectSenderVerification(in Input) (SenderVerification, bool) {
	h := newHeaderLookup(in.Headers)
	subject := strings.ToLower(strings.TrimSpace(in.Subject))
	if IsSystemReport(in) || isDeliveryFailure(h, subject, in.Languages) {
		return SenderVerification{}, false
	}

	// Strip quoted history so a human replying above a quoted gateway message
	// does not trigger false positives.
	unquotedBody := StripQuoted(in.BodyText, slices.Concat(in.Languages, optOutLanguages)...)
	text := foldAccents(quoteFolder.Replace(strings.ToLower(strings.TrimSpace(in.Subject + "\n" + unquotedBody))))
	from := strings.ToLower(h.first("From"))
	fromDomain := senderDomain(from)

	hasStrongPhrase := containsAnySubstring(text, strongChallengePhrases)
	hasVerifyCue := hasStrongPhrase || containsAnySubstring(text, verificationActionCues)
	hasAntiSpamChallenge := hasStrongPhrase || (containsAnySubstring(text, antiSpamCues) && containsAnySubstring(text, verificationActionCues))
	hasAutoSignal := hasAutomatedVerificationSignal(h, from)

	// 1. Dedicated challenge-only headers (e.g. X-Boxbe-Notice, X-Challenge-Response, X-TMDA).
	for _, dh := range dedicatedChallengeHeaders {
		if !h.has(dh.header) {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(h.first(dh.header)))
		if benignHeaderValues[val] {
			continue
		}
		p := inferProvider(dh.provider, fromDomain, text, in.BodyText, in.BodyHTML)
		return SenderVerification{
			Provider: p,
			URL:      ExtractVerificationURL(in.BodyText, in.BodyHTML, p),
		}, true
	}

	// 2. Known gateway vendor headers (e.g. X-Mailinblack, X-Altospam, X-SpamArrest).
	// Guards against benign pass-through headers such as "X-Altospam: clean" on
	// ordinary human replies.
	for _, gw := range knownVerificationGateways {
		for _, hdr := range gw.headers {
			if !h.has(hdr) {
				continue
			}
			val := strings.ToLower(strings.TrimSpace(h.first(hdr)))
			if benignHeaderValues[val] {
				continue
			}
			url := ExtractVerificationURL(in.BodyText, in.BodyHTML, gw.provider)
			explicit := containsAnySubstring(val, explicitChallengeHeaderTokens)
			gatewayURL := url != "" && urlMatchesGateway(url, gw)
			gatewayFrom := domainMatchesAny(fromDomain, gw.domains)
			if explicit || gatewayURL || gatewayFrom || hasVerifyCue || hasAutoSignal {
				return SenderVerification{
					Provider: gw.provider,
					URL:      url,
				}, true
			}
		}
	}

	// 3. Known gateway sender domain (e.g. antispam@mailinblack.com, verify@spamarrest.com)
	// or known gateway challenge URL paired with verification wording.
	for _, gw := range knownVerificationGateways {
		gatewayFrom := domainMatchesAny(fromDomain, gw.domains)
		url := ExtractVerificationURL(in.BodyText, in.BodyHTML, gw.provider)
		gatewayURL := url != "" && urlMatchesGateway(url, gw)
		brandMentioned := containsAnySubstring(text, gw.brands)

		if gatewayFrom && (hasVerifyCue || gatewayURL) {
			return SenderVerification{Provider: gw.provider, URL: url}, true
		}
		if gatewayURL && (hasVerifyCue || hasAutoSignal || brandMentioned) {
			return SenderVerification{Provider: gw.provider, URL: url}, true
		}
		if brandMentioned && hasAntiSpamChallenge && (hasAutoSignal || url != "") {
			return SenderVerification{Provider: gw.provider, URL: url}, true
		}
	}

	// 4. Generic anti-spam challenge-response gateway without a known vendor
	// brand: requires explicit held-message / anti-spam challenge wording AND
	// either an automated header/sender or a safe verification URL.
	if hasAntiSpamChallenge {
		url := ExtractVerificationURL(in.BodyText, in.BodyHTML, VerificationProviderGeneric)
		if hasAutoSignal || url != "" {
			return SenderVerification{
				Provider: VerificationProviderGeneric,
				URL:      url,
			}, true
		}
	}

	return SenderVerification{}, false
}

func hasAutomatedVerificationSignal(h headerLookup, from string) bool {
	if as := strings.ToLower(h.first("Auto-Submitted")); as != "" && as != "no" {
		return true
	}
	if h.has("X-Autoreply") || h.has("X-Autorespond") || h.first("X-Auto-Response-Suppress") != "" {
		return true
	}
	switch strings.ToLower(h.first("Precedence")) {
	case "auto_reply", "bulk", "junk", "list":
		return true
	}
	if rp := strings.TrimSpace(h.first("Return-Path")); rp == "<>" || (rp == "" && h.has("Return-Path")) {
		return true
	}
	for _, token := range []string{"no-reply@", "noreply@", "donotreply@", "antispam@", "anti-spam@", "challenge@", "verify@", "verification@", "mailer@"} {
		if strings.Contains(from, token) {
			return true
		}
	}
	return false
}

func inferProvider(fallback, fromDomain, foldedText, plain, rawHTML string) string {
	for _, gw := range knownVerificationGateways {
		if domainMatchesAny(fromDomain, gw.domains) || containsAnySubstring(foldedText, gw.brands) {
			return gw.provider
		}
		if u := ExtractVerificationURL(plain, rawHTML, gw.provider); u != "" && urlMatchesGateway(u, gw) {
			return gw.provider
		}
	}
	return fallback
}

func senderDomain(from string) string {
	at := strings.LastIndex(from, "@")
	if at < 0 {
		return ""
	}
	rest := from[at+1:]
	if i := strings.IndexAny(rest, " >)\t\r\n"); i >= 0 {
		rest = rest[:i]
	}
	return strings.Trim(strings.ToLower(strings.TrimSpace(rest)), ">.")
}

func domainMatchesAny(host string, domains []string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func urlMatchesGateway(rawURL string, gw gatewaySpec) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return domainMatchesAny(u.Hostname(), gw.domains)
}

func containsAnySubstring(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

var (
	plainURLRe           = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\)\]]+`)
	htmlHrefRe           = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>` + "`" + `]+))`)
	htmlBlockquoteRe     = regexp.MustCompile(`(?is)<blockquote\b[^>]*>.*?</blockquote>`)
	htmlReplyContainerRe = regexp.MustCompile(`(?i)<div\b[^>]*(?:class\s*=\s*["'][^"']*\bgmail_quote\b[^"']*["']|id\s*=\s*["'](?:divRplyFwdMsg|appendonsend)["'])[^>]*>`)
)

// excludedURLSubstrings filters out non-challenge links (assets, legal pages,
// social profiles, schema namespaces) when ranking candidate verification URLs.
var excludedURLSubstrings = []string{
	".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js",
	"/privacy", "/terms", "/legal", "/cgu", "/mentions-legales",
	"/unsubscribe", "/optout", "/opt-out",
	"w3.org", "schemas.microsoft.com",
	"linkedin.com", "facebook.com", "twitter.com", "x.com", "instagram.com", "youtube.com",
}

// verificationURLCues boost URLs whose path or query indicates an interactive
// sender verification / allowlist / challenge endpoint.
var verificationURLCues = []string{
	"verif",
	"auth",
	"valid",
	"confirm",
	"challenge",
	"captcha",
	"release",
	"allow",
	"whitelist",
	"guest",
	"invitation",
	"unblock",
	"protect",
	"token",
	"ticket",
	"key=",
	"id=",
	"/a1",
}

// ExtractVerificationURL locates and sanitizes the best http/https verification
// link from a sender-verification message (plain text and optional HTML).
// Returns "" when no safe challenge link is found.
func ExtractVerificationURL(plain, rawHTML, provider string) string {
	// Only extract URLs from the unquoted challenge text/HTML so links quoted
	// from earlier messages in the thread never trigger a false positive.
	stripped := StripQuoted(plain, optOutLanguages...)
	candidates := collectCandidateURLs(stripped, rawHTML)

	var gwSpec *gatewaySpec
	for i := range knownVerificationGateways {
		if knownVerificationGateways[i].provider == provider {
			gwSpec = &knownVerificationGateways[i]
			break
		}
	}

	bestURL := ""
	bestScore := -1
	seen := map[string]bool{}
	for _, raw := range candidates {
		clean := SanitizeVerificationURL(raw)
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true

		score, ok := scoreVerificationURL(clean, gwSpec)
		if !ok {
			continue
		}
		if score > bestScore {
			bestScore = score
			bestURL = clean
		}
	}
	return bestURL
}

func collectCandidateURLs(plain, rawHTML string) []string {
	var out []string
	if rawHTML != "" {
		unquotedHTML := stripQuotedHTML(rawHTML)
		for _, m := range htmlHrefRe.FindAllStringSubmatch(unquotedHTML, 32) {
			raw := m[1]
			if raw == "" {
				raw = m[2]
			}
			if raw == "" {
				raw = m[3]
			}
			raw = html.UnescapeString(strings.TrimSpace(raw))
			if raw != "" {
				out = append(out, raw)
			}
		}
	}
	if plain != "" {
		for _, m := range plainURLRe.FindAllString(plain, 32) {
			out = append(out, m)
		}
	}
	return out
}

// stripQuotedHTML removes common quoted-thread HTML containers (<blockquote>,
// Gmail's .gmail_quote, Outlook's #divRplyFwdMsg / #appendonsend) so a human
// reply quoting a previous gateway message does not surface the quoted link.
func stripQuotedHTML(rawHTML string) string {
	s := rawHTML
	if loc := htmlReplyContainerRe.FindStringIndex(s); loc != nil {
		s = s[:loc[0]]
	}
	for {
		next := htmlBlockquoteRe.ReplaceAllString(s, "")
		if next == s {
			break
		}
		s = next
	}
	return s
}

func scoreVerificationURL(clean string, gw *gatewaySpec) (int, bool) {
	u, err := url.Parse(clean)
	if err != nil {
		return 0, false
	}
	lower := strings.ToLower(clean)
	pathAndQuery := strings.ToLower(u.Path)
	if u.RawQuery != "" {
		pathAndQuery += "?" + strings.ToLower(u.RawQuery)
	}
	for _, ex := range excludedURLSubstrings {
		if strings.Contains(lower, ex) {
			return 0, false
		}
	}
	// Bare vendor homepages (e.g. "https://www.mailinblack.com/") are marketing
	// footers, never interactive verification links.
	hasChallengePath := (u.Path != "" && u.Path != "/") || u.RawQuery != ""
	if !hasChallengePath {
		return 0, false
	}

	score := 10
	if u.Scheme == "https" {
		score += 10
	}
	if gw != nil && domainMatchesAny(u.Hostname(), gw.domains) {
		score += 100
	} else {
		for _, known := range knownVerificationGateways {
			if domainMatchesAny(u.Hostname(), known.domains) {
				score += 80
				break
			}
		}
	}
	if containsAnySubstring(pathAndQuery, verificationURLCues) {
		score += 40
	}
	return score, true
}

// SanitizeVerificationURL validates and normalizes a candidate verification
// URL. Only clean http/https URLs with a public hostname and no embedded
// credentials or control characters are accepted; everything else returns "".
func SanitizeVerificationURL(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimLeft(s, "<([{\"'")
	s = strings.TrimRight(s, ".,;:'\")>]}")
	if s == "" || len(s) > maxVerificationURLLen {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if u.Opaque != "" || u.User != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !isSafePublicHost(host) {
		return ""
	}
	u.Scheme = scheme
	return u.String()
}

func isSafePublicHost(host string) bool {
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		return !(addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsUnspecified() || addr.IsMulticast())
	}
	if !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
