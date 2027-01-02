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
	for _, tc := range []struct {
		name, ui string
		headers  []string
		want     string
	}{
		{"ui precedence", "ru-RU et", []string{"et;q=1, ru;q=0"}, "ru"},
		{"ui overrides invalid header", "ru-RU et", []string{"et;q=-0.1, ru;q=0.5"}, "ru"},
		{"first supported ui", "de-DE lt-LT et", []string{"en"}, "lt"},
		{"weighted", "", []string{"et;q=0.2, ru-RU;q=0.9, en;q=0.5"}, "ru"},
		{"uppercase quality names", "", []string{"et;Q=1, ru;Q=0.5"}, "et"},
		{"mixed case quality names", "", []string{"et;q=0.2, ru-RU;Q=0.9, en;q=0.5"}, "ru"},
		{"uppercase zero excluded", "", []string{"et;Q=0, ru;q=0.5"}, "ru"},
		{"mixed case tie keeps order", "", []string{"lt-LT;Q=0.7, et;q=0.7"}, "lt"},
		{"ui overrides uppercase qualities", "lt-LT et", []string{"et;Q=1, ru;q=0.5"}, "lt"},
		{"uppercase malformed weight", "", []string{"et;Q=-0.1, ru;q=0.5"}, "lv"},
		{"mixed case multiple lines", "", []string{"et;Q=0.2", "ru-RU;q=0.9"}, "ru"},
		{"uppercase quality with whitespace", "", []string{"et; \tQ \t=0.2, ru;q=0.5"}, "ru"},
		{"uppercase only zero", "", []string{"et;Q=0, ru;Q=0.000"}, "lv"},
		{"uppercase nonfinite weight", "", []string{"et;Q=-Inf, ru;q=0.5"}, "lv"},
		{"unknown quality parameter", "", []string{"et;Quality=1, ru;q=0.5"}, "lv"},
		{"implicit weight", "", []string{"et;q=0.4, lt-LT"}, "lt"},
		{"tie keeps order", "", []string{"lt-LT;q=0.7, et;q=0.7"}, "lt"},
		{"regional and case", "", []string{"ET-ee"}, "et"},
		{"unsupported high weight", "de", []string{"fr;q=1, ru-RU;q=0.6, et;q=0.5"}, "ru"},
		{"zero excluded", "", []string{"et;q=0, ru;q=0.5"}, "ru"},
		{"fractional zero excluded", "", []string{"et;q=0.000, ru;q=0.500"}, "ru"},
		{"weight boundaries", "", []string{"ru;q=0, et;q=1.000"}, "et"},
		{"whitespace around weight", "", []string{"et; q = 0.2, ru; q=0.5"}, "ru"},
		{"only zero", "", []string{"et;q=0, ru;q=0"}, "lv"},
		{"unsupported", "de", []string{"de-DE, fr;q=0.5"}, "lv"},
		{"wildcard", "", []string{"*;q=1, et;q=0.5"}, "et"},
		{"empty", "", nil, "lv"},
		{"invalid weight", "", []string{"et;q=bad"}, "lv"},
		{"invalid after supported", "", []string{"et;q=0.8, ??;q=0.5"}, "lv"},
		{"negative", "", []string{"et;q=-0.1"}, "lv"},
		{"mixed negative", "", []string{"et;q=-0.1, ru;q=0.5"}, "lv"},
		{"negative after valid", "", []string{"ru;q=0.5, et;q=-0.1"}, "lv"},
		{"unsupported negative", "de", []string{"fr;q=-0.1, ru;q=0.5"}, "lv"},
		{"mixed negative infinity", "", []string{"et;q=-Inf, ru;q=0.5"}, "lv"},
		{"mixed negative underflow", "", []string{"et;q=-1e-999, ru;q=0.5"}, "lv"},
		{"mixed negative zero", "", []string{"et;q=-0, ru;q=0.5"}, "lv"},
		{"out of range", "", []string{"et;q=1.5"}, "lv"},
		{"mixed positive infinity", "", []string{"et;q=+Inf, ru;q=0.5"}, "lv"},
		{"not a number", "", []string{"et;q=NaN, ru;q=0.5"}, "lv"},
		{"mixed malformed weight", "", []string{"et;q=bad, ru;q=0.5"}, "lv"},
		{"empty weight parameter", "", []string{"et;, ru;q=0.5"}, "lv"},
		{"excess precision", "", []string{"et;q=0.0000, ru;q=0.5"}, "lv"},
		{"exponent weight", "", []string{"et;q=5e-1, ru;q=0.9"}, "lv"},
		{"multiple weighted lines", "", []string{"et;q=0.2", "ru-RU;q=0.9, en;q=0.5"}, "ru"},
		{"multiple tied lines", "", []string{"lt-LT;q=0.7", "et;q=0.7"}, "lt"},
		{"multiple zero lines", "", []string{"et;q=0", "ru;q=0.5"}, "ru"},
		{"multiple invalid lines", "", []string{"ru;q=0.5", "et;q=-0.1"}, "lv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := e.browser()
			q := authQuery(url.Values{"ui_locales": {tc.ui}})
			req, err := http.NewRequest(http.MethodGet, e.issuer+"/authorize?"+q.Encode(), nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, header := range tc.headers {
				req.Header.Add("Accept-Language", header)
			}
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
