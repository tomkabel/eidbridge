package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tomkabel/eidbridge/internal/authn"
	"github.com/tomkabel/eidbridge/internal/authn/authntest"
)

func TestLocaleNegotiationHTMLAndStart(t *testing.T) {
	e := newWeb(t, wopt{fake: true})
	e.web.cfg.DefaultLocale = "lv"
	started := make(chan authn.StartRequest, 1)
	e.fake.Next = func(r authn.StartRequest) authntest.Outcome {
		started <- r
		return authntest.Success
	}
	for _, tc := range []struct{ name, ui, header, want string }{
		{"ui precedence", "ru-RU et", "et;q=1, ru;q=0", "ru"},
		{"first supported ui", "de-DE lt-LT et", "en", "lt"},
		{"weighted", "", "et;q=0.2, ru-RU;q=0.9, en;q=0.5", "ru"},
		{"implicit weight", "", "et;q=0.4, lt-LT", "lt"},
		{"tie keeps order", "", "lt-LT;q=0.7, et;q=0.7", "lt"},
		{"regional and case", "", "ET-ee", "et"},
		{"unsupported high weight", "de", "fr;q=1, ru-RU;q=0.6, et;q=0.5", "ru"},
		{"zero excluded", "", "et;q=0, ru;q=0.5", "ru"},
		{"only zero", "", "et;q=0, ru;q=0", "lv"},
		{"unsupported", "de", "de-DE, fr;q=0.5", "lv"},
		{"wildcard", "", "*;q=1, et;q=0.5", "et"},
		{"empty", "", "", "lv"},
		{"invalid weight", "", "et;q=bad", "lv"},
		{"invalid after supported", "", "et;q=0.8, ??;q=0.5", "lv"},
		{"negative", "", "et;q=-0.1", "lv"},
		{"out of range", "", "et;q=1.5", "lv"},
		{"not a number", "", "et;q=NaN", "lv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := e.browser()
			q := authQuery(url.Values{"ui_locales": {tc.ui}})
			req, err := http.NewRequest(http.MethodGet, e.issuer+"/authorize?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Language", tc.header)
			resp, err := b.nr.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			readAll(resp)
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("authorize status: %d", resp.StatusCode)
			}
			loc := resp.Header.Get("Location")
			id := loc[strings.LastIndex(loc, "/")+1:]
			resp, err = b.c.Get(e.srv.URL + loc)
			if err != nil {
				t.Fatal(err)
			}
			page := readAll(resp)
			if !strings.Contains(page, `<html lang="`+tc.want+`">`) || !strings.Contains(page, catalogs[tc.want]["choose.heading"]) {
				t.Errorf("choose HTML does not use %q catalog", tc.want)
			}
			resp = b.start(id, page, "fake", authn.FlowQR, nil)
			readAll(resp)
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("start status: %d", resp.StatusCode)
			}
			select {
			case got := <-started:
				if got.Lang != tc.want || got.ClientID != "rp" {
					t.Errorf("started locale/client = %q/%q, want %q/rp", got.Lang, got.ClientID, tc.want)
				}
			default:
				t.Fatal("method did not start")
			}
			resp, err = b.c.Get(e.srv.URL + loc)
			if err != nil {
				t.Fatal(err)
			}
			if page = readAll(resp); !strings.Contains(page, `<html lang="`+tc.want+`">`) {
				t.Errorf("started HTML does not use locale %q", tc.want)
			}
		})
	}
}
