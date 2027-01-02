package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise config.Load -> Build -> the browser flow -> the serialized RP API
// request, so a method-only test cannot hide missing startup wiring.
func TestClientDisplayTextWiring(t *testing.T) {
	clients := filepath.Join(t.TempDir(), "clients.json")
	if err := os.WriteFile(clients, []byte(`[
		{"client_id":"alpha","client_secret":"integration-secret-integration-secret","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://rp.example/cb"],"sub_mode":"pairwise","display_text":{"en":"Alpha English","et":"Alpha eesti"}},
		{"client_id":"beta","client_secret":"integration-secret-integration-secret","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://rp.example/cb"],"sub_mode":"pairwise","display_text":{"et":"Beta eesti"}},
		{"client_id":"plain","client_secret":"integration-secret-integration-secret","token_endpoint_auth_method":"client_secret_basic","redirect_uris":["https://rp.example/cb"],"sub_mode":"pairwise"}
	]`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newStack(t, map[string]string{
		"EIDBRIDGE_CLIENTS_FILE":         clients,
		"EIDBRIDGE_SMARTID_DISPLAY_TEXT": "Global English",
		"EIDBRIDGE_MOCK_DOCUMENT":        "manual",
		"EIDBRIDGE_PER_IP_BURST":         "1000",
		"EIDBRIDGE_PER_TARGET_BURST":     "100",
	})
	type request struct {
		path         string
		interactions string
	}
	requests := make(chan request, 1)
	s.app.Fixture.CreateHook = func(w http.ResponseWriter, r *http.Request) bool {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return false
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		var wire struct {
			Interactions string `json:"interactions"`
		}
		if err := json.Unmarshal(b, &wire); err != nil {
			t.Error(err)
		}
		requests <- request{r.URL.Path, wire.Interactions}
		return false
	}
	for _, flow := range []string{"qr", "same-device", "notification"} {
		for _, tc := range []struct{ client, lang, text, protocolLang string }{
			{"alpha", "et", "Alpha eesti", "est"},
			{"beta", "et", "Beta eesti", "est"},
			{"alpha", "ru", "Alpha English", "rus"},
			{"beta", "ru", "Global English", "rus"},
			{"plain", "lv", "Global English", "lav"},
			{"plain", "en", "Global English", "eng"},
			{"alpha", "en", "Alpha English", "eng"},
		} {
			t.Run(flow+"/"+tc.client+"/"+tc.lang, func(t *testing.T) {
				q := url.Values{"client_id": {tc.client}, "redirect_uri": {"https://rp.example/cb"}, "response_type": {"code"},
					"scope": {"openid"}, "state": {"display-text"}, "nonce": {"display-text"}, "ui_locales": {tc.lang},
					"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
				resp, err := s.b.Get(s.issuer + "/authorize?" + q.Encode())
				if err != nil {
					t.Fatal(err)
				}
				page := body(resp)
				ft := ftRe.FindStringSubmatch(page)
				if resp.StatusCode != http.StatusOK || ft == nil {
					t.Fatalf("choose page: %d %.200s", resp.StatusCode, page)
				}
				if !strings.Contains(page, `<html lang="`+tc.lang+`">`) {
					t.Fatalf("choose page locale is not %q", tc.lang)
				}
				flowURL := resp.Request.URL.String()
				// Client scope and locale must come from the authorize request,
				// even if the submitted form carries different values.
				form := url.Values{"ft": {ft[1]}, "method": {"smartid"}, "flow": {flow},
					"client_id": {"alpha"}, "lang": {"en"}, "ui_locales": {"en"}, "display_text": {"Form text"}}
				if flow == "notification" {
					form.Set("country", "EE")
					form.Set("personal_code", "40404040009")
				}
				resp, err = s.nr.PostForm(flowURL+"/start", form)
				if err != nil {
					t.Fatal(err)
				}
				body(resp)
				if resp.StatusCode != http.StatusSeeOther {
					t.Fatalf("start status: %d", resp.StatusCode)
				}
				var got request
				select {
				case got = <-requests:
				default:
					t.Fatal("no upstream creation request")
				}
				wantPath := "/smart-id-rp/v3/authentication/device-link/anonymous"
				if flow == "notification" {
					wantPath = "/smart-id-rp/v3/authentication/notification/etsi/PNOEE-40404040009"
				}
				if got.path != wantPath {
					t.Errorf("upstream path = %q, want %q", got.path, wantPath)
				}
				decoded, err := base64.StdEncoding.DecodeString(got.interactions)
				if err != nil {
					t.Fatal(err)
				}
				var interactions []struct {
					Type string `json:"type"`
					Text string `json:"displayText60"`
				}
				if err := json.Unmarshal(decoded, &interactions); err != nil {
					t.Fatal(err)
				}
				if len(interactions) != 1 || interactions[0].Type != "displayTextAndPIN" || interactions[0].Text != tc.text {
					t.Errorf("upstream interactions = %s, want text %q", decoded, tc.text)
				}
				resp, err = s.b.Get(flowURL)
				if err != nil {
					t.Fatal(err)
				}
				page = body(resp)
				if !strings.Contains(page, `<html lang="`+tc.lang+`">`) {
					t.Errorf("started page locale is not %q", tc.lang)
				}
				if flow == "same-device" && !strings.Contains(page, "lang="+tc.protocolLang+"&amp;") {
					t.Errorf("same-device link language is not %q", tc.protocolLang)
				}
			})
		}
	}
}
