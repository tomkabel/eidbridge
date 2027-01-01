//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// This uses exactly the same startBridge and browser helpers as the IdP tests,
// without Docker. Two sequential lifetimes catch leaked children and ports.
func TestStandaloneMockLogin(t *testing.T) {
	for i := 0; i < 2; i++ {
		var dir string
		var children []*childProcess
		t.Run(fmt.Sprintf("lifetime-%d", i+1), func(t *testing.T) {
			const callback = "http://localhost:18081/callback"
			bc := startBridge(t, "standalone-test", "client_secret_basic", callback)
			dir = bc.dir
			children = []*childProcess{bc.bridge, bc.mock}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			provider, err := oidc.NewProvider(ctx, bridgeIssuer)
			if err != nil {
				t.Fatal(err)
			}
			conf := oauth2.Config{ClientID: bc.ID, ClientSecret: bc.Secret, RedirectURL: callback,
				Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID, "profile"}}
			const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
			authURL := conf.AuthCodeURL("standalone-state", oauth2.S256ChallengeOption(verifier),
				oauth2.SetAuthURLParam("nonce", "standalone-nonce"))
			final := newBrowser(t).Follow(authURL, callback, nil)
			if final.Query().Get("state") != "standalone-state" || final.Query().Get("code") == "" {
				t.Fatalf("login did not return an authorization code and state: %s", final)
			}
			tok, err := conf.Exchange(ctx, final.Query().Get("code"), oauth2.VerifierOption(verifier))
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := tok.Extra("id_token").(string)
			id, err := provider.Verifier(&oidc.Config{ClientID: bc.ID}).Verify(ctx, raw)
			if err != nil {
				t.Fatal(err)
			}
			var claims struct {
				ACR        string   `json:"acr"`
				Env        string   `json:"eid_env"`
				Method     string   `json:"eid_method"`
				Country    string   `json:"country"`
				GivenName  string   `json:"given_name"`
				FamilyName string   `json:"family_name"`
				AMR        []string `json:"amr"`
			}
			if err := id.Claims(&claims); err != nil {
				t.Fatal(err)
			}
			if id.Nonce != "standalone-nonce" || len(id.Subject) < 16 || strings.Contains(id.Subject, "40404040009") ||
				claims.ACR != "demo" || claims.Env != "demo" || claims.Method != "smartid" || claims.Country != "EE" ||
				claims.GivenName != "OK" || claims.FamilyName != "TEST" || strings.Join(claims.AMR, ",") != "smartid" {
				t.Fatalf("unexpected synthetic identity or demo claims: sub=%q nonce=%q claims=%+v", id.Subject, id.Nonce, claims)
			}

			// Killing the actual upstream must fail a fresh login. This would
			// succeed if startBridge accidentally used an in-process fixture.
			// Leave the second mock running to exercise ordinary cleanup too.
			if i != 0 {
				return
			}
			bc.mock.stop(t)
			b := newBrowser(t)
			flow := b.Follow(authURL, bridgeIssuer+"/flow/", nil)
			_, page := b.do(http.MethodGet, flow.String(), nil)
			ft := ftRe.FindStringSubmatch(page)
			if ft == nil {
				t.Fatalf("no flow token at %s", flow)
			}
			b.do(http.MethodPost, flow.String()+"/start", url.Values{
				"ft": {html.UnescapeString(ft[1])}, "method": {"smartid"}, "flow": {"qr"}})
			_, body := b.do(http.MethodGet, flow.String()+"/status", nil)
			var status struct{ State string }
			if err := json.Unmarshal([]byte(body), &status); err != nil || status.State != "failed" {
				t.Fatalf("login with stopped mock: state=%q err=%v body=%.500s", status.State, err, body)
			}
		})
		// t.Run has completed all child cleanups, including the temporary CA
		// and signing keys, before the next simulated provider starts.
		portFree(t, bridgePort)
		for _, child := range children {
			select {
			case <-child.done:
			default:
				t.Errorf("harness child survived cleanup: %s", child.cmd.Path)
			}
		}
		if dir != "" {
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("harness directory survived cleanup: %s (%v)", dir, err)
			}
		}
	}
}
