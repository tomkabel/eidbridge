package smartid

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tomkabel/eidbridge/internal/authn"
	"github.com/tomkabel/eidbridge/internal/smartid/smartidtest"
)

func captureDisplayText(t *testing.T, srv *smartidtest.Server) <-chan string {
	t.Helper()
	texts := make(chan string, 1)
	srv.CreateHook = func(w http.ResponseWriter, r *http.Request) bool {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			http.Error(w, "cannot read request", http.StatusBadRequest)
			return true
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		var wire struct {
			Interactions string `json:"interactions"`
		}
		if err := json.Unmarshal(body, &wire); err != nil {
			t.Error(err)
		}
		decoded, err := base64.StdEncoding.DecodeString(wire.Interactions)
		if err != nil {
			t.Error(err)
		}
		var interactions []struct {
			Type string `json:"type"`
			Text string `json:"displayText60"`
		}
		if err := json.Unmarshal(decoded, &interactions); err != nil {
			t.Error(err)
		}
		if len(interactions) != 1 || interactions[0].Type != "displayTextAndPIN" {
			t.Errorf("unexpected interactions: %s", decoded)
			texts <- ""
		} else {
			texts <- interactions[0].Text
		}
		return false
	}
	return texts
}

func TestMethodClientDisplayTextFallbacks(t *testing.T) {
	h := newHarness(t)
	cfg := h.m.cfg
	cfg.DisplayText = map[string]string{"en": "Global English", "et": "Global eesti", "lv": "Global Latvian"}
	cfg.ClientDisplayText = map[string]map[string]string{
		"alpha": {"en": "Alpha English", "et": "Alpha eesti"},
		"beta":  {"ru": "Beta Russian"},
		"plain": nil,
		"empty": {},
	}
	m, err := NewMethod(cfg)
	if err != nil {
		t.Fatal(err)
	}
	texts := captureDisplayText(t, h.srv)
	for _, flow := range cfg.Flows {
		for _, tc := range []struct{ client, lang, text, protocolLang string }{
			{"alpha", "et", "Alpha eesti", "est"},
			{"beta", "ru", "Beta Russian", "rus"},
			{"alpha", "lv", "Alpha English", "lav"},
			{"beta", "lv", "Global Latvian", "lav"},
			{"beta", "lt", "Global English", "lit"},
			{"alpha", "en", "Alpha English", "eng"},
			{"plain", "et", "Global eesti", "est"},
			{"empty", "et", "Global eesti", "est"},
			{"unknown", "et", "Global eesti", "est"},
			{"", "et", "Global eesti", "est"},
			{"unknown", "unsupported", "Global English", "eng"},
		} {
			t.Run(flow+"/"+tc.client+"/"+tc.lang, func(t *testing.T) {
				p, err := m.Start(context.Background(), authn.StartRequest{Flow: flow, ClientID: tc.client, Lang: tc.lang,
					CallbackURL: "https://bridge.example/cb", Input: map[string]string{"country": "EE", "personal_code": "40404040009"}})
				if err != nil {
					t.Fatal(err)
				}
				defer p.Destroy()
				if got := <-texts; got != tc.text {
					t.Errorf("serialized display text = %q, want %q", got, tc.text)
				}
				// The v3 notification request has no language field or device
				// link; its session still retains the selected protocol language.
				if got := p.(*pending).s.Lang; got != tc.protocolLang {
					t.Errorf("session language = %q, want %q", got, tc.protocolLang)
				}
				ui, err := p.UI(time.Now())
				if err != nil {
					t.Fatal(err)
				}
				link := ui.QRPayload
				if flow == authn.FlowSameDevice {
					link = ui.AppLink
				}
				if flow != authn.FlowNotification {
					u, err := url.Parse(link)
					if err != nil {
						t.Fatal(err)
					}
					if got := u.Query().Get("lang"); got != tc.protocolLang {
						t.Errorf("device link language = %q, want %q", got, tc.protocolLang)
					}
				}
			})
		}
	}
	if !reflect.DeepEqual(cfg.DisplayText, map[string]string{"en": "Global English", "et": "Global eesti", "lv": "Global Latvian"}) ||
		!reflect.DeepEqual(cfg.ClientDisplayText, map[string]map[string]string{
			"alpha": {"en": "Alpha English", "et": "Alpha eesti"}, "beta": {"ru": "Beta Russian"}, "plain": nil, "empty": {},
		}) {
		t.Fatal("method mutated the supplied display text maps")
	}
}

func TestMethodDisplayTextSnapshot(t *testing.T) {
	h := newHarness(t)
	cfg := h.m.cfg
	cfg.DisplayText = map[string]string{"en": "Global English"}
	cfg.ClientDisplayText = map[string]map[string]string{"alpha": {"et": "Alpha eesti"}, "beta": {"en": "Beta English"}}
	m, err := NewMethod(cfg)
	if err != nil {
		t.Fatal(err)
	}
	texts := captureDisplayText(t, h.srv)
	// Mutating a retained map cannot invalidate a method's validated text or
	// change the display text of another client.
	cfg.DisplayText["en"] = strings.Repeat("x", 61)
	cfg.ClientDisplayText["alpha"]["et"] = ""
	cfg.ClientDisplayText["beta"] = map[string]string{"en": "Replaced"}
	delete(cfg.ClientDisplayText, "alpha")
	for _, tc := range []struct{ client, want string }{
		{"alpha", "Alpha eesti"}, {"beta", "Beta English"}, {"unknown", "Global English"},
	} {
		p, err := m.Start(context.Background(), authn.StartRequest{Flow: authn.FlowQR, ClientID: tc.client, Lang: "et"})
		if err != nil {
			t.Fatal(err)
		}
		p.Destroy()
		if got := <-texts; got != tc.want {
			t.Errorf("client %q text after caller mutation = %q, want %q", tc.client, got, tc.want)
		}
	}
}

func TestMethodDisplayTextUnicodeLimits(t *testing.T) {
	h := newHarness(t)
	for _, scope := range []string{"global", "client"} {
		for _, tc := range []struct {
			name, text string
			valid      bool
		}{
			{"empty", "", false},
			{"60 ASCII", strings.Repeat("x", 60), true},
			{"61 ASCII", strings.Repeat("x", 61), false},
			{"60 Unicode", strings.Repeat("ä", 60), true},
			{"61 Unicode", strings.Repeat("ä", 61), false},
		} {
			t.Run(scope+"/"+tc.name, func(t *testing.T) {
				cfg := h.m.cfg
				cfg.DisplayText = map[string]string{"en": "Global English"}
				if scope == "global" {
					cfg.DisplayText["et"] = tc.text
				} else {
					// Validate even a client/language that no request uses.
					cfg.ClientDisplayText = map[string]map[string]string{"unused": {"unused": tc.text}}
				}
				if _, err := NewMethod(cfg); (err == nil) != tc.valid {
					t.Errorf("NewMethod error = %v, want valid=%v", err, tc.valid)
				}
			})
		}
	}
	if h.srv.Creates.Load() != 0 {
		t.Fatal("validating display text created an upstream request")
	}
}
