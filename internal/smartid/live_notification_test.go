package smartid

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLiveDemoNotification runs with EIDBRIDGE_LIVE=1 using only SK's
// published demo relying party and synthetic accounts. It never captures
// exchanges. As with the other live login tests, liveStatus skips revocation
// for demo mock certificates (ADR 0001); this does not prove revocation works
// and does not change production status checking.
func TestLiveDemoNotification(t *testing.T) {
	c := liveClient(t)
	c.cfg.Recorder = nil

	for _, tc := range []struct {
		name        string
		semanticsID string
		endResult   string
		reason      string
	}{
		{"success", "PNOEE-40504040001", "OK", ""},
		{"refused", "PNOEE-30403039917", "USER_REFUSED", ReasonRefused},
		{"wrong-vc", "PNOEE-30403039972", "WRONG_VC", ReasonWrongCode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()

			createCtx, cancelCreate := context.WithTimeout(ctx, 20*time.Second)
			s, err := c.StartNotification(createCtx, NotificationRequest{
				SemanticsID: tc.semanticsID, DisplayText60: "eidbridge live test",
			})
			cancelCreate()
			if err != nil {
				failLiveNotificationRequest(t, "create notification", err)
			}
			defer s.Destroy()

			if s.Flow != FlowNotification || s.ExpectedIdentity != tc.semanticsID {
				t.Fatal("notification session did not retain the requested flow and identity")
			}
			if len(s.VC) != 4 || s.VC != NotificationVC(s.rpChallenge) {
				t.Fatal("notification verification code must be four digits derived from the session challenge")
			}
			for _, digit := range s.VC {
				if digit < '0' || digit > '9' {
					t.Fatal("notification verification code contains a non-digit")
				}
			}

			var st *Status
			// Cap both elapsed time and request count, even if RUNNING returns
			// immediately. Transport errors are failures, never retried.
			for attempt := 0; attempt < 12; attempt++ {
				pollCtx, cancelPoll := context.WithTimeout(ctx, 15*time.Second)
				st, err = c.Poll(pollCtx, s.ID, 10*time.Second)
				cancelPoll()
				if err != nil {
					failLiveNotificationRequest(t, "poll notification", err)
				}
				if st.State == "COMPLETE" {
					break
				}
			}
			if st.State != "COMPLETE" || st.Result == nil {
				t.Fatal("notification did not complete within the polling budget")
			}
			if st.Result.EndResult != tc.endResult {
				t.Fatalf("terminal result differs from expected %s", tc.endResult)
			}

			outcomeErr := Outcome(st)
			id, verifyErr := c.VerifyContext(ctx, s, st, nil)
			if tc.reason != "" {
				if outcomeErr == nil || ReasonOf(outcomeErr) != tc.reason {
					t.Fatalf("terminal outcome must fail with reason %s", tc.reason)
				}
				if verifyErr == nil || ReasonOf(verifyErr) != tc.reason || id != nil {
					t.Fatalf("verification must fail with reason %s and no accepted identity", tc.reason)
				}
				return
			}
			if outcomeErr != nil {
				t.Fatalf("successful terminal outcome rejected: reason=%s", ReasonOf(outcomeErr))
			}
			if verifyErr != nil {
				t.Fatalf("notification verification failed: reason=%s", ReasonOf(verifyErr))
			}
			if id == nil {
				t.Fatal("notification verification returned no identity")
			}
			if id.IDType != "PNO" || id.Country != "EE" || id.Code != "40504040001" {
				t.Fatal("verified identity does not match the expected synthetic account")
			}
			if id.FlowType != FlowNotification || id.CertLevel != LevelQualified {
				t.Fatal("verified identity has an unexpected flow or certificate level")
			}
		})
	}
}

// Report controlled diagnostics only: transport errors can embed the request
// URL (including the account or session), so do not print the original error.
func failLiveNotificationRequest(t *testing.T, operation string, err error) {
	t.Helper()
	var httpErr *HTTPError
	if errors.As(err, &httpErr) {
		t.Fatalf("%s failed: reason=%s HTTP status=%d", operation, ReasonOf(err), httpErr.Status)
	}
	t.Fatalf("%s failed: reason=%s error type=%T", operation, ReasonOf(err), err)
}
