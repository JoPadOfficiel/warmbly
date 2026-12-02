package repository

import "testing"

func TestReplyClassMatchesSenderVerification(t *testing.T) {
	if !replyClassMatches("reply_automated", "sender_verification") {
		t.Errorf("reply_automated should match sender_verification")
	}
	for _, field := range []string{"reply_positive", "reply_negative", "reply_neutral"} {
		if replyClassMatches(field, "sender_verification") {
			t.Errorf("%s should not match sender_verification", field)
		}
	}
}
