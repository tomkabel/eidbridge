// Package config loads eidbridge configuration from environment variables
// and an optional JSON file, and enforces the startup invariants of
// architecture ADR-003 and ADR-008. Mode has no default. Demo mode supplies
// documented defaults so a clean clone reaches a QR page; production
// requires every bounded value to be set explicitly.
package config

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tomkabel/eidbridge/internal/mobileid"
	"github.com/tomkabel/eidbridge/internal/oidc"
	"github.com/tomkabel/eidbridge/internal/smartid"
	"github.com/tomkabel/eidbridge/internal/tlspin"
)

// Option documents one setting. Options is the single source for parsing
// documentation (docs/configuration.md is generated from it and checked in
// CI).
type Option struct {
	Env     string
	Demo    string // demo default ("" = none)
	ProdReq bool   // must be set explicitly in production
	Bounds  string
	Desc    string
}

// Options lists every environment variable.
var Options = []Option{
	{"EIDBRIDGE_MODE", "", false, "demo or production", "Required, no default. `--demo` sets demo."},
	{"EIDBRIDGE_LISTEN", ":8080", false, "", "Listen address."},
	{"EIDBRIDGE_ISSUER", "http://localhost:8080", true, "production: https; demo: https or http://localhost", "Public base URL. Demo appends `/demo` to form the issuer."},
	{"EIDBRIDGE_METHODS", "smartid", false, "smartid, mobileid, webeid, eudi, smartid-v2", "Enabled methods, comma-separated, in chooser order."},
	{"EIDBRIDGE_CLIENTS_FILE", "", true, "", "JSON file with static OIDC clients. Demo without it registers the sample client `demo-rp`."},
	{"EIDBRIDGE_DEMO_CLIENT_SECRET", "demo-client-secret-not-for-production-use", false, "demo only", "Secret of the built-in demo client."},
	{"EIDBRIDGE_DEMO_REDIRECT_URIS", "http://localhost:8081/callback", false, "demo only", "Redirect URIs of the built-in demo client."},
	{"EIDBRIDGE_KEY_DIR", "./data/demo-keys", true, "mode 0700, key files 0600", "Signing-key directory (keys.json manifest). Demo generates a `demo-` key when empty."},
	{"EIDBRIDGE_SUB_KEY_FILE", "", true, "32-byte keys", "JSON `{\"current\":N,\"keys\":{\"N\":\"<base64>\"}}` with versioned K_sub. Demo uses a random in-memory key."},
	{"EIDBRIDGE_SUB_MIGRATION", "", false, "days 1–90", "JSON migration declaration `{\"from\":1,\"to\":2,\"started\":\"2026-11-20T00:00:00Z\",\"days\":30,\"clients\":{\"id\":\"c:id\"}}`."},
	{"EIDBRIDGE_DEMO_KEY_DENYLIST", "", false, "hex SHA-256 SPKI fingerprints", "Comma-separated key fingerprints production must refuse."},
	{"EIDBRIDGE_METHOD_ACR", "", false, "JSON map", "Operator-backed acr per method, e.g. `{\"smartid\":\"urn:example:loa:high\"}` (ADR 0003)."},
	{"EIDBRIDGE_FLOW_TTL", "120s", true, "≥ long poll + 30 s, ≤ 300 s", "Flow timeout; the absolute flow deadline adds 30 s."},
	{"EIDBRIDGE_ACCESS_TOKEN_LIFETIME", "300s", true, "1–300 s", "Sealed access-token lifetime; ID tokens use the same."},
	{"EIDBRIDGE_CLOCK_SKEW", "30s", true, "0–120 s", "Allowed clock skew for client assertions."},
	{"EIDBRIDGE_RETRY_BUDGET", "3", true, "1–10", "Upstream poll retries for transient errors."},
	{"EIDBRIDGE_RETRY_BASE", "500ms", true, "50 ms–10 s", "First retry backoff (doubles)."},
	{"EIDBRIDGE_GRACE_PERIOD", "60s", true, "10–300 s", "SIGTERM drain limit."},
	{"EIDBRIDGE_MAX_FLOWS", "10000", true, "1–1,000,000", "Pending-flow ceiling (NFR-003)."},
	{"EIDBRIDGE_CODE_STORE_CAP", "20000", true, "≥ MAX_FLOWS", "Code store slots: reservations, codes and tombstones."},
	{"EIDBRIDGE_POLL_SLOTS", "1000", true, "1–MAX_FLOWS", "Upstream concurrency (one long poll per pending flow)."},
	{"EIDBRIDGE_UPSTREAM_RATE", "50", true, "requests/s", "Global upstream request rate."},
	{"EIDBRIDGE_PER_IP_BURST", "20", true, "", "Per-IP (IPv4 or IPv6 /64) burst for new flows."},
	{"EIDBRIDGE_PER_IP_RATE", "1", true, "per second", "Per-IP refill rate."},
	{"EIDBRIDGE_PER_CLIENT_BURST", "1000", true, "", "Per-client burst."},
	{"EIDBRIDGE_PER_CLIENT_RATE", "50", true, "per second", "Per-client refill rate."},
	{"EIDBRIDGE_PER_TARGET_BURST", "3", true, "", "Per notification target (person) burst."},
	{"EIDBRIDGE_PER_TARGET_RATE", "0.01", true, "per second", "Per-target refill rate."},
	{"EIDBRIDGE_BUCKET_CAP", "100000", true, "", "Maximum tracked rate-limit keys per bucket map."},
	{"EIDBRIDGE_TRUSTED_PROXIES", "", false, "CIDRs", "Proxy hops whose X-Forwarded-For is trusted. Empty: forwarding headers are ignored."},
	{"EIDBRIDGE_DEFAULT_LOCALE", "en", false, "en, et, lv, lt, ru", "Fallback locale."},
	{"EIDBRIDGE_REMEMBER_METHOD", "false", false, "true or false", "Offer an opt-in method preference cookie (chooser only)."},
	{"EIDBRIDGE_SIGNING_ENABLED", "false", false, "true or false", "Serve the Smart-ID signing digest relay at /api/v1/sign (Story 8.1). Needs `smartid` in EIDBRIDGE_METHODS and clients with `signing_allowed` and client_secret_basic. No legal or qualified-signature claim is made."},
	{"EIDBRIDGE_SIGNING_CA_DIR", "", false, "directory", "Signing-certificate CAs; empty uses EIDBRIDGE_SMARTID_AUTH_CA_DIR."},
	{"EIDBRIDGE_LOG_LEVEL", "info", false, "info or debug", "Redaction applies at every level."},
	{"EIDBRIDGE_TLS_CERT_FILE", "", false, "PEM", "Serve HTTPS directly (otherwise terminate TLS at a proxy)."},
	{"EIDBRIDGE_TLS_KEY_FILE", "", false, "PEM, mode 0600", "Key for EIDBRIDGE_TLS_CERT_FILE."},
	{"EIDBRIDGE_MOCK_DOCUMENT", "PNOEE-40404040009-MOCK-Q", false, "mock env only", "Test document the fixture upstream uses to auto-complete device-link sessions; `manual` waits for the mock interface."},
	{"EIDBRIDGE_MOCK_LISTEN", "127.0.0.1:0", false, "loopback only, mock env", "Address of the built-in fixture upstream (RP API and automated testing interface)."},
	{"EIDBRIDGE_SMARTID_ENV", "demo", true, "demo, production, mock", "Must agree with mode; mock (fixture upstream) is demo-only."},
	{"EIDBRIDGE_SMARTID_BASE_URL", "https://sid.demo.sk.ee/smart-id-rp", true, "", "RP API base URL (without /v3)."},
	{"EIDBRIDGE_RP_UUID", "00000000-0000-4000-8000-000000000000", true, "", "Relying-party UUID from your agreement."},
	{"EIDBRIDGE_RP_NAME", "DEMO", true, "", "Registered relying-party name, byte-exact."},
	{"EIDBRIDGE_SMARTID_TLS_PINS", "disabled", true, "sha256/<b64>[,…] or disabled", "SPKI pins (current and next)."},
	{"EIDBRIDGE_SMARTID_TLS_PINS_DISABLED_ACK", "", false, "I_UNDERSTAND", "Production acknowledgement for disabled pins."},
	{"EIDBRIDGE_SMARTID_AUTH_CA_DIR", "trust/demo/smartid-auth-ca", true, "", "Authentication CA certificates (separate from TLS trust)."},
	{"EIDBRIDGE_SMARTID_POLICY_OIDS", "1.3.6.1.4.1.10015.17.2", true, "dotted OIDs", "Certificate policies the end-entity certificate must carry (Q-02)."},
	{"EIDBRIDGE_SMARTID_CERT_LEVEL", "QUALIFIED", false, "ADVANCED or QUALIFIED", "Minimum certificate level."},
	{"EIDBRIDGE_SMARTID_FLOWS", "device-link", false, "device-link, notification", "device-link offers QR and same-device; notification is opt-in."},
	{"EIDBRIDGE_SMARTID_CERT_STATUS", "ocsp", true, "ocsp or none (demo only)", "Certificate status checking."},
	{"EIDBRIDGE_SMARTID_STATUS_HOSTS", "aia.demo.sk.ee,c.sk.ee", true, "host[:port] list", "Allow-listed OCSP/CRL hosts."},
	{"EIDBRIDGE_SMARTID_DISPLAY_TEXT", "Log in to the service", false, "≤ 60 characters", "Text shown on the device; per-client overrides in the clients file."},
	{"EIDBRIDGE_SMARTID_V2_RP_UUID", "00000000-0000-0000-0000-000000000000", true, "UUID", "Legacy RP API v2 relying-party UUID (only read when `smartid-v2` is in EIDBRIDGE_METHODS). Host, pins, CAs and status come from the Smart-ID settings; the v2 base URL is EIDBRIDGE_SMARTID_BASE_URL + /v2."},
	{"EIDBRIDGE_SMARTID_V2_RP_NAME", "DEMO", true, "≤ 32 bytes", "Legacy RP API v2 relying-party name."},
	{"EIDBRIDGE_MOBILEID_ENV", "demo", true, "demo, production, mock", "Mobile-ID (only read when `mobileid` is in EIDBRIDGE_METHODS). Must agree with mode; mock is demo-only."},
	{"EIDBRIDGE_MOBILEID_BASE_URL", "https://tsp.demo.sk.ee/mid-api", true, "", "MID REST API base URL."},
	{"EIDBRIDGE_MOBILEID_RP_UUID", "00000000-0000-0000-0000-000000000000", true, "lower-case UUID", "Mobile-ID relying-party UUID from your agreement."},
	{"EIDBRIDGE_MOBILEID_RP_NAME", "DEMO", true, "", "Mobile-ID relying-party name."},
	{"EIDBRIDGE_MOBILEID_TLS_PINS", "disabled", true, "sha256/<b64>[,…] or disabled", "SPKI pins of the MID API host (current and next)."},
	{"EIDBRIDGE_MOBILEID_TLS_PINS_DISABLED_ACK", "", false, "I_UNDERSTAND", "Production acknowledgement for disabled Mobile-ID pins."},
	{"EIDBRIDGE_MOBILEID_AUTH_CA_DIR", "trust/demo/mobileid-auth-ca", true, "", "Mobile-ID authentication CA certificates."},
	{"EIDBRIDGE_MOBILEID_POLICY_OIDS", "1.3.6.1.4.1.10015.18.1", true, "dotted OIDs", "Certificate policies the Mobile-ID certificate must carry."},
	{"EIDBRIDGE_MOBILEID_CERT_STATUS", "ocsp", true, "ocsp or none (demo only)", "Mobile-ID certificate status checking. The demo OCSP marks demo certificates as non-issued; use none in demo."},
	{"EIDBRIDGE_MOBILEID_STATUS_HOSTS", "aia.demo.sk.ee,c.sk.ee", true, "host[:port] list", "Allow-listed OCSP/CRL hosts for Mobile-ID."},
	{"EIDBRIDGE_MOBILEID_DISPLAY_TEXT", "Log in", false, "≤ 40 GSM-7 characters", "Text shown on the phone next to the relying-party name."},
	{"EIDBRIDGE_WEBEID_ENV", "demo", true, "demo, production, mock", "ID-card through Web eID (only read when `webeid` is in EIDBRIDGE_METHODS). Needs an https issuer. mock trusts a synthetic card CA and is demo-only."},
	{"EIDBRIDGE_WEBEID_CA_DIR", "trust/demo/webeid-ca", true, "", "Card authentication CA certificates (demo: SK test ID-card CAs)."},
	{"EIDBRIDGE_WEBEID_CERT_STATUS", "ocsp", true, "ocsp or none (demo only)", "Card certificate status checking."},
	{"EIDBRIDGE_WEBEID_STATUS_HOSTS", "aia.demo.sk.ee,c.sk.ee", true, "host[:port] list", "Allow-listed OCSP/CRL hosts for card certificates."},
	{"EIDBRIDGE_EUDI_ENV", "demo", true, "demo, production, mock", "EUDI Wallet over OpenID4VP (only read when `eudi` is in EIDBRIDGE_METHODS). Needs an https issuer. mock trusts the built-in simulated PID provider and is demo-only."},
	{"EIDBRIDGE_EUDI_PID_CA_DIR", "", true, "", "PID provider CA certificates (issuer JWT x5c and status list signers). Required unless mock."},
	{"EIDBRIDGE_EUDI_VERIFIER_CERT_FILE", "", true, "PEM, leaf first", "Relying-party access certificate chain; client_id is x509_hash of the leaf. Demo without it: a self-signed certificate per start."},
	{"EIDBRIDGE_EUDI_VERIFIER_KEY_FILE", "", true, "PEM P-256, mode 0600", "Key of the access certificate."},
	{"EIDBRIDGE_EUDI_VCT", "urn:eudi:pid:1", false, "comma list", "Accepted credential types."},
	{"EIDBRIDGE_EUDI_STATUS_HOSTS", "", false, "host[:port] list", "Allow-listed Token Status List hosts. A credential with a status reference from another host fails closed."},
	{"EIDBRIDGE_EUDI_REQUIRE_STATUS", "false", false, "true or false", "Refuse credentials without a status reference."},
	{"EIDBRIDGE_EUDI_FLOWS", "qr,same-device", false, "qr, same-device", "Wallet flows offered."},
	{"EIDBRIDGE_WEBEID_DISALLOWED_POLICIES", "1.3.6.1.4.1.10015.18.1,1.3.6.1.4.1.10015.17.2", false, "dotted OIDs", "Certificate policies a card certificate must not carry (default: Mobile-ID and Smart-ID)."},
}

// Config is the validated configuration.
type Config struct {
	Mode                                                 string
	Demo                                                 bool
	Listen                                               string
	BaseURL                                              string
	Issuer                                               string
	Methods                                              []string
	Clients                                              []oidc.Client
	KeyDir                                               string
	Subjects                                             *oidc.Subjects
	DenyFP                                               []string
	MethodACR                                            map[string]string
	FlowTTL, AccessTokenTTL, ClockSkew, RetryBase, Grace time.Duration
	RetryBudget                                          int
	MaxFlows, CodeCap, PollSlots, BucketCap              int
	UpstreamRate                                         float64
	PerIP, PerClient, PerTarget                          [2]float64 // burst, rate
	TrustedProxies                                       []netip.Prefix
	DefaultLocale                                        string
	RememberMethod                                       bool
	// Signing enables the digest relay (Story 8.1); SigningCADir may be empty.
	SigningEnabled           bool
	SigningCADir             string
	LogDebug                 bool
	TLSCert, TLSKey          string
	MockDocument, MockListen string
	Warnings                 []string
	Deviations               []string

	SmartID  SmartIDConfig
	MobileID MobileIDConfig
	// SmartIDV2 holds the legacy v2 relying party (Story 7.5).
	SmartIDV2 struct{ RPUUID, RPName string }
	WebEID    WebEIDConfig
	EUDI      EUDIConfig
	Extra     map[string]string // method-specific variables, parsed by their packages
}

// SmartIDConfig is the Smart-ID method configuration.
type SmartIDConfig struct {
	Env, BaseURL, RPUUID, RPName string
	Pins                         tlspin.Resolved
	CADir                        string
	PolicyOIDs                   []string
	CertLevel                    string
	Flows                        []string
	CertStatus                   string
	StatusHosts                  []string
	DisplayText                  string
	Trust                        *smartid.TrustStore
}

// MobileIDConfig is the Mobile-ID method configuration.
type MobileIDConfig struct {
	Env, BaseURL, RPUUID, RPName string
	Pins                         tlspin.Resolved
	CADir                        string
	PolicyOIDs                   []string
	CertStatus                   string
	StatusHosts                  []string
	DisplayText                  string
	Trust                        *smartid.TrustStore
}

// WebEIDConfig is the Web eID (ID-card) method configuration.
type WebEIDConfig struct {
	Env, CADir, CertStatus          string
	StatusHosts, DisallowedPolicies []string
	Trust                           *smartid.TrustStore
}

// EUDIConfig is the EUDI Wallet method configuration.
type EUDIConfig struct {
	Env, PIDCADir, CertFile, KeyFile string
	VCTs, StatusHosts, Flows         []string
	RequireStatus                    bool
	Trust                            *smartid.TrustStore
}

// Getenv abstracts the environment for tests.
type Getenv func(string) string

// Load reads configuration. demoFlag is the --demo flag; file is the
// optional JSON config file (clients, method_acr).
func Load(env Getenv, demoFlag bool, root string) (*Config, error) {
	mode := env("EIDBRIDGE_MODE")
	if demoFlag {
		if mode == "production" {
			return nil, errors.New("config: --demo conflicts with EIDBRIDGE_MODE=production")
		}
		mode = "demo"
	}
	if mode != "demo" && mode != "production" {
		return nil, errors.New("config: EIDBRIDGE_MODE is required (demo or production); there is no default")
	}
	c := &Config{Mode: mode, Demo: mode == "demo", Extra: map[string]string{}}
	var missing []string
	get := func(name string) string {
		v := env(name)
		if v != "" {
			return v
		}
		for _, o := range Options {
			if o.Env == name {
				if !c.Demo && o.ProdReq {
					missing = append(missing, name)
					return ""
				}
				return o.Demo
			}
		}
		return ""
	}
	dur := func(name string, lo, hi time.Duration) time.Duration {
		v := get(name)
		if v == "" {
			return 0
		}
		d, err := time.ParseDuration(v)
		if err != nil || d < lo || d > hi {
			missing = append(missing, fmt.Sprintf("%s=%q (bounds %v–%v)", name, v, lo, hi))
		}
		return d
	}
	num := func(name string, lo, hi float64) float64 {
		v := get(name)
		if v == "" {
			return 0
		}
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < lo || f > hi {
			missing = append(missing, fmt.Sprintf("%s=%q (bounds %v–%v)", name, v, lo, hi))
		}
		return f
	}
	c.Listen = get("EIDBRIDGE_LISTEN")
	c.BaseURL = strings.TrimRight(get("EIDBRIDGE_ISSUER"), "/")
	c.Methods = splitList(get("EIDBRIDGE_METHODS"))
	c.FlowTTL = dur("EIDBRIDGE_FLOW_TTL", 40*time.Second, 300*time.Second)
	c.AccessTokenTTL = dur("EIDBRIDGE_ACCESS_TOKEN_LIFETIME", time.Second, 300*time.Second)
	c.ClockSkew = dur("EIDBRIDGE_CLOCK_SKEW", 0, 120*time.Second)
	c.RetryBase = dur("EIDBRIDGE_RETRY_BASE", 50*time.Millisecond, 10*time.Second)
	c.Grace = dur("EIDBRIDGE_GRACE_PERIOD", 10*time.Second, 300*time.Second)
	c.RetryBudget = int(num("EIDBRIDGE_RETRY_BUDGET", 1, 10))
	c.MaxFlows = int(num("EIDBRIDGE_MAX_FLOWS", 1, 1e6))
	c.CodeCap = int(num("EIDBRIDGE_CODE_STORE_CAP", 1, 1e7))
	c.PollSlots = int(num("EIDBRIDGE_POLL_SLOTS", 1, 1e6))
	c.UpstreamRate = num("EIDBRIDGE_UPSTREAM_RATE", 0.1, 1e5)
	c.PerIP = [2]float64{num("EIDBRIDGE_PER_IP_BURST", 1, 1e6), num("EIDBRIDGE_PER_IP_RATE", 0.0001, 1e5)}
	c.PerClient = [2]float64{num("EIDBRIDGE_PER_CLIENT_BURST", 1, 1e7), num("EIDBRIDGE_PER_CLIENT_RATE", 0.0001, 1e6)}
	c.PerTarget = [2]float64{num("EIDBRIDGE_PER_TARGET_BURST", 1, 1e4), num("EIDBRIDGE_PER_TARGET_RATE", 0.00001, 100)}
	c.BucketCap = int(num("EIDBRIDGE_BUCKET_CAP", 10, 1e7))
	c.DefaultLocale = get("EIDBRIDGE_DEFAULT_LOCALE")
	c.RememberMethod = get("EIDBRIDGE_REMEMBER_METHOD") == "true"
	c.SigningEnabled = get("EIDBRIDGE_SIGNING_ENABLED") == "true"
	if c.SigningEnabled {
		c.SigningCADir = get("EIDBRIDGE_SIGNING_CA_DIR")
		if c.SigningCADir != "" && !filepath.IsAbs(c.SigningCADir) && root != "" {
			c.SigningCADir = filepath.Join(root, c.SigningCADir)
		}
		if !contains(c.Methods, "smartid") {
			return nil, errors.New("config: EIDBRIDGE_SIGNING_ENABLED needs smartid in EIDBRIDGE_METHODS")
		}
	}
	c.LogDebug = get("EIDBRIDGE_LOG_LEVEL") == "debug"
	c.TLSCert, c.TLSKey = env("EIDBRIDGE_TLS_CERT_FILE"), env("EIDBRIDGE_TLS_KEY_FILE")
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, errors.New("config: EIDBRIDGE_TLS_CERT_FILE and EIDBRIDGE_TLS_KEY_FILE go together")
	}
	c.MockDocument, c.MockListen = get("EIDBRIDGE_MOCK_DOCUMENT"), get("EIDBRIDGE_MOCK_LISTEN")
	c.KeyDir = get("EIDBRIDGE_KEY_DIR")
	if c.KeyDir != "" && !filepath.IsAbs(c.KeyDir) && root != "" {
		c.KeyDir = filepath.Join(root, c.KeyDir)
	}
	if v := env("EIDBRIDGE_DEMO_KEY_DENYLIST"); v != "" {
		c.DenyFP = splitList(v)
	}
	if v := env("EIDBRIDGE_METHOD_ACR"); v != "" {
		if err := json.Unmarshal([]byte(v), &c.MethodACR); err != nil {
			return nil, errors.New("config: EIDBRIDGE_METHOD_ACR must be a JSON object")
		}
		if c.Demo {
			return nil, errors.New("config: EIDBRIDGE_METHOD_ACR is production-only; demo always emits acr=demo")
		}
	}
	for _, p := range splitList(env("EIDBRIDGE_TRUSTED_PROXIES")) {
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("config: EIDBRIDGE_TRUSTED_PROXIES: %q is not a CIDR", p)
		}
		c.TrustedProxies = append(c.TrustedProxies, pr)
	}
	c.SmartID = SmartIDConfig{Env: get("EIDBRIDGE_SMARTID_ENV"), BaseURL: strings.TrimRight(get("EIDBRIDGE_SMARTID_BASE_URL"), "/"),
		RPUUID: get("EIDBRIDGE_RP_UUID"), RPName: get("EIDBRIDGE_RP_NAME"), CADir: get("EIDBRIDGE_SMARTID_AUTH_CA_DIR"),
		PolicyOIDs: splitList(get("EIDBRIDGE_SMARTID_POLICY_OIDS")), CertLevel: get("EIDBRIDGE_SMARTID_CERT_LEVEL"),
		CertStatus: get("EIDBRIDGE_SMARTID_CERT_STATUS"), StatusHosts: splitList(get("EIDBRIDGE_SMARTID_STATUS_HOSTS")),
		DisplayText: get("EIDBRIDGE_SMARTID_DISPLAY_TEXT")}
	if c.SmartID.CADir != "" && !filepath.IsAbs(c.SmartID.CADir) && root != "" {
		c.SmartID.CADir = filepath.Join(root, c.SmartID.CADir)
	}
	for _, f := range splitList(get("EIDBRIDGE_SMARTID_FLOWS")) {
		switch f {
		case "device-link":
			c.SmartID.Flows = append(c.SmartID.Flows, "qr", "same-device")
		case "notification":
			c.SmartID.Flows = append(c.SmartID.Flows, "notification")
		default:
			return nil, fmt.Errorf("config: EIDBRIDGE_SMARTID_FLOWS: unknown flow %q", f)
		}
	}
	pinVal := get("EIDBRIDGE_SMARTID_TLS_PINS")
	var midPins string
	if contains(c.Methods, "mobileid") {
		m := &c.MobileID
		*m = MobileIDConfig{Env: get("EIDBRIDGE_MOBILEID_ENV"), BaseURL: strings.TrimRight(get("EIDBRIDGE_MOBILEID_BASE_URL"), "/"),
			RPUUID: get("EIDBRIDGE_MOBILEID_RP_UUID"), RPName: get("EIDBRIDGE_MOBILEID_RP_NAME"), CADir: get("EIDBRIDGE_MOBILEID_AUTH_CA_DIR"),
			PolicyOIDs: splitList(get("EIDBRIDGE_MOBILEID_POLICY_OIDS")), CertStatus: get("EIDBRIDGE_MOBILEID_CERT_STATUS"),
			StatusHosts: splitList(get("EIDBRIDGE_MOBILEID_STATUS_HOSTS")), DisplayText: get("EIDBRIDGE_MOBILEID_DISPLAY_TEXT")}
		if m.CADir != "" && !filepath.IsAbs(m.CADir) && root != "" {
			m.CADir = filepath.Join(root, m.CADir)
		}
		midPins = get("EIDBRIDGE_MOBILEID_TLS_PINS")
	}
	if contains(c.Methods, "smartid-v2") {
		c.SmartIDV2.RPUUID, c.SmartIDV2.RPName = get("EIDBRIDGE_SMARTID_V2_RP_UUID"), get("EIDBRIDGE_SMARTID_V2_RP_NAME")
	}
	if contains(c.Methods, "webeid") {
		w := &c.WebEID
		*w = WebEIDConfig{Env: get("EIDBRIDGE_WEBEID_ENV"), CADir: get("EIDBRIDGE_WEBEID_CA_DIR"), CertStatus: get("EIDBRIDGE_WEBEID_CERT_STATUS"),
			StatusHosts: splitList(get("EIDBRIDGE_WEBEID_STATUS_HOSTS")), DisallowedPolicies: splitList(get("EIDBRIDGE_WEBEID_DISALLOWED_POLICIES"))}
		if w.CADir != "" && !filepath.IsAbs(w.CADir) && root != "" {
			w.CADir = filepath.Join(root, w.CADir)
		}
	}
	if contains(c.Methods, "eudi") {
		e := &c.EUDI
		*e = EUDIConfig{Env: get("EIDBRIDGE_EUDI_ENV"), PIDCADir: get("EIDBRIDGE_EUDI_PID_CA_DIR"), CertFile: get("EIDBRIDGE_EUDI_VERIFIER_CERT_FILE"),
			KeyFile: get("EIDBRIDGE_EUDI_VERIFIER_KEY_FILE"), VCTs: splitList(get("EIDBRIDGE_EUDI_VCT")), StatusHosts: splitList(get("EIDBRIDGE_EUDI_STATUS_HOSTS")),
			RequireStatus: get("EIDBRIDGE_EUDI_REQUIRE_STATUS") == "true", Flows: splitList(get("EIDBRIDGE_EUDI_FLOWS"))}
		if e.PIDCADir != "" && !filepath.IsAbs(e.PIDCADir) && root != "" {
			e.PIDCADir = filepath.Join(root, e.PIDCADir)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("config: production requires explicit values (or a value is out of bounds): %s", strings.Join(missing, ", "))
	}
	if contains(c.Methods, "smartid") {
		pins, err := tlspin.Policy(mode, pinVal, env("EIDBRIDGE_SMARTID_TLS_PINS_DISABLED_ACK") == "I_UNDERSTAND")
		if err != nil {
			return nil, fmt.Errorf("config: EIDBRIDGE_SMARTID_TLS_PINS: %w", err)
		}
		c.SmartID.Pins = pins
		if pins.Warning != "" {
			c.Warnings = append(c.Warnings, pins.Warning)
		}
		if pins.Deviation != "" {
			c.Deviations = append(c.Deviations, pins.Deviation)
		}
	}
	if contains(c.Methods, "mobileid") && c.MobileID.Env != "mock" {
		pins, err := tlspin.Policy(mode, midPins, env("EIDBRIDGE_MOBILEID_TLS_PINS_DISABLED_ACK") == "I_UNDERSTAND")
		if err != nil {
			return nil, fmt.Errorf("config: EIDBRIDGE_MOBILEID_TLS_PINS: %w", err)
		}
		c.MobileID.Pins = pins
		if pins.Warning != "" {
			c.Warnings = append(c.Warnings, "Mobile-ID: "+pins.Warning)
		}
		if pins.Deviation != "" {
			c.Deviations = append(c.Deviations, "Mobile-ID: "+pins.Deviation)
		}
	}
	if err := c.invariants(env, root); err != nil {
		return nil, err
	}
	if err := c.checkSigningCA(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) invariants(env Getenv, root string) error {
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: EIDBRIDGE_ISSUER must be an absolute URL")
	}
	switch {
	case !c.Demo && u.Scheme != "https":
		return errors.New("config: production issuer must be https")
	case c.Demo && u.Scheme == "http" && u.Hostname() != "localhost":
		return errors.New("config: demo allows http only on localhost")
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("config: issuer scheme must be https")
	}
	if !c.Demo && strings.HasSuffix(u.Path, "/demo") {
		return errors.New("config: the /demo issuer path is reserved for demo mode")
	}
	c.Issuer = c.BaseURL
	if c.Demo {
		c.Issuer += "/demo"
	}
	if c.PollSlots > c.MaxFlows {
		return errors.New("config: EIDBRIDGE_POLL_SLOTS must not exceed EIDBRIDGE_MAX_FLOWS")
	}
	if c.CodeCap < c.MaxFlows {
		return errors.New("config: EIDBRIDGE_CODE_STORE_CAP must be at least EIDBRIDGE_MAX_FLOWS")
	}
	if len(c.Methods) == 0 {
		return errors.New("config: EIDBRIDGE_METHODS is empty")
	}
	for _, m := range c.Methods {
		if !contains([]string{"smartid", "mobileid", "webeid", "eudi", "smartid-v2"}, m) {
			return fmt.Errorf("config: unknown method %q", m)
		}
	}
	if !contains([]string{"en", "et", "lv", "lt", "ru"}, c.DefaultLocale) {
		return errors.New("config: EIDBRIDGE_DEFAULT_LOCALE must be en, et, lv, lt or ru")
	}
	if err := c.loadClients(env, root); err != nil {
		return err
	}
	if err := c.loadSubjects(env); err != nil {
		return err
	}
	if contains(c.Methods, "smartid") {
		if err := c.smartIDInvariants(); err != nil {
			return err
		}
	}
	if contains(c.Methods, "smartid-v2") {
		v := c.SmartIDV2
		if len(v.RPName) > 32 || v.RPName == "" {
			return errors.New("config: EIDBRIDGE_SMARTID_V2_RP_NAME must be 1–32 bytes")
		}
		demoRP := v.RPUUID == DemoMIDRPUUID || v.RPName == DemoRPName
		if !c.Demo && demoRP {
			return errors.New("config: production refuses the public Smart-ID v2 demo relying-party identity")
		}
		if c.Demo && (v.RPUUID != DemoMIDRPUUID || v.RPName != DemoRPName) && c.SmartID.Env != "mock" {
			return errors.New("config: demo mode uses the public Smart-ID v2 demo relying party only")
		}
		if !contains(c.Methods, "smartid") && c.SmartID.Env != "mock" {
			if err := c.smartIDInvariants(); err != nil {
				return err
			}
		}
		c.Warnings = append(c.Warnings, "Smart-ID RP API v2 is legacy; move to v3 (docs/smartid-v2-migration.md)")
	}
	if contains(c.Methods, "mobileid") {
		if err := c.mobileIDInvariants(); err != nil {
			return err
		}
	}
	if contains(c.Methods, "webeid") {
		if err := c.webEIDInvariants(); err != nil {
			return err
		}
	}
	if contains(c.Methods, "eudi") {
		if err := c.eudiInvariants(); err != nil {
			return err
		}
	}
	return nil
}

// eudiInvariants applies ADR-003 to the wallet method.
func (c *Config) eudiInvariants() error {
	e := &c.EUDI
	if !strings.HasPrefix(c.BaseURL, "https://") {
		return errors.New("config: eudi needs an https EIDBRIDGE_ISSUER (the wallet posts to an https response URI)")
	}
	switch {
	case c.Demo && e.Env == "production", !c.Demo && e.Env != "production":
		return fmt.Errorf("config: EIDBRIDGE_EUDI_ENV=%s disagrees with mode %s", e.Env, c.Mode)
	case e.Env != "demo" && e.Env != "production" && e.Env != "mock":
		return errors.New("config: EIDBRIDGE_EUDI_ENV must be demo, production or mock")
	}
	if len(e.VCTs) == 0 {
		return errors.New("config: EIDBRIDGE_EUDI_VCT is empty")
	}
	for _, f := range e.Flows {
		if f != "qr" && f != "same-device" {
			return fmt.Errorf("config: EIDBRIDGE_EUDI_FLOWS: unknown flow %q", f)
		}
	}
	if len(e.Flows) == 0 {
		return errors.New("config: EIDBRIDGE_EUDI_FLOWS is empty")
	}
	if (e.CertFile == "") != (e.KeyFile == "") {
		return errors.New("config: set both EIDBRIDGE_EUDI_VERIFIER_CERT_FILE and EIDBRIDGE_EUDI_VERIFIER_KEY_FILE")
	}
	if !c.Demo && e.CertFile == "" {
		return errors.New("config: production requires a verifier access certificate")
	}
	if e.Env == "mock" {
		c.Warnings = append(c.Warnings, "EUDI Wallet trusts the built-in simulated PID provider (mock): synthetic identities only")
		return nil
	}
	if !c.Demo {
		for _, h := range e.StatusHosts {
			if IsDemoHost(h) {
				return fmt.Errorf("config: production refuses demo host %s in EIDBRIDGE_EUDI_STATUS_HOSTS", h)
			}
		}
	}
	trust, err := smartid.LoadCADir(e.PIDCADir)
	if err != nil {
		return fmt.Errorf("config: EUDI PID provider trust: %w", err)
	}
	for _, crt := range trust.Certificates() {
		sum := sha256.Sum256(crt.Raw)
		if _, isDemo := DemoCAFingerprints[hex.EncodeToString(sum[:])]; isDemo && !c.Demo {
			return fmt.Errorf("config: production refuses demo CA %q (mixed trust)", crt.Subject.CommonName)
		}
	}
	e.Trust = trust
	return nil
}

// webEIDInvariants applies ADR-003 to the ID-card method: https issuer
// (the token is bound to the origin), environment agrees with mode, demo
// trust and demo status hosts never in production.
func (c *Config) webEIDInvariants() error {
	w := &c.WebEID
	if !strings.HasPrefix(c.BaseURL, "https://") {
		return errors.New("config: webeid needs an https EIDBRIDGE_ISSUER (Web eID binds the token to the https origin)")
	}
	switch {
	case c.Demo && w.Env == "production", !c.Demo && w.Env != "production":
		return fmt.Errorf("config: EIDBRIDGE_WEBEID_ENV=%s disagrees with mode %s", w.Env, c.Mode)
	case w.Env != "demo" && w.Env != "production" && w.Env != "mock":
		return errors.New("config: EIDBRIDGE_WEBEID_ENV must be demo, production or mock")
	}
	for _, o := range w.DisallowedPolicies {
		if _, err := x509.ParseOID(o); err != nil {
			return fmt.Errorf("config: EIDBRIDGE_WEBEID_DISALLOWED_POLICIES: %q is not an OID", o)
		}
	}
	if w.Env == "mock" {
		c.Warnings = append(c.Warnings, "Web eID trusts a synthetic card CA (mock): synthetic identities only")
		return nil
	}
	if w.CertStatus != "ocsp" && w.CertStatus != "none" {
		return errors.New("config: EIDBRIDGE_WEBEID_CERT_STATUS must be ocsp or none")
	}
	if !c.Demo {
		if w.CertStatus != "ocsp" {
			return errors.New("config: production requires EIDBRIDGE_WEBEID_CERT_STATUS=ocsp")
		}
		for _, sh := range w.StatusHosts {
			if IsDemoHost(sh) {
				return fmt.Errorf("config: production refuses demo host %s in EIDBRIDGE_WEBEID_STATUS_HOSTS", sh)
			}
		}
	}
	if w.CertStatus == "none" {
		c.Warnings = append(c.Warnings, "Web eID certificate status checking is off (demo only)")
	}
	trust, err := smartid.LoadCADir(w.CADir)
	if err != nil {
		return fmt.Errorf("config: Web eID: %w", err)
	}
	for _, crt := range trust.Certificates() {
		sum := sha256.Sum256(crt.Raw)
		_, isDemo := DemoCAFingerprints[hex.EncodeToString(sum[:])]
		switch {
		case !c.Demo && isDemo:
			return fmt.Errorf("config: production refuses demo CA %q (mixed trust)", crt.Subject.CommonName)
		case c.Demo && !isDemo:
			return fmt.Errorf("config: demo mode refuses non-demo CA %q (mixed trust)", crt.Subject.CommonName)
		}
	}
	w.Trust = trust
	return nil
}

// mobileIDInvariants applies the demo/production rules of ADR-003 to
// Mobile-ID: environment agrees with mode, demo hosts, RP identity and CAs
// never mix with production, production checks status and policies.
func (c *Config) mobileIDInvariants() error {
	m := &c.MobileID
	switch {
	case c.Demo && m.Env == "production", !c.Demo && m.Env != "production":
		return fmt.Errorf("config: EIDBRIDGE_MOBILEID_ENV=%s disagrees with mode %s", m.Env, c.Mode)
	case m.Env != "demo" && m.Env != "production" && m.Env != "mock":
		return errors.New("config: EIDBRIDGE_MOBILEID_ENV must be demo, production or mock")
	}
	if !mobileid.ValidDisplayText(m.DisplayText) {
		return errors.New("config: EIDBRIDGE_MOBILEID_DISPLAY_TEXT must be ≤ 40 plain GSM-7 characters")
	}
	if m.Env == "mock" {
		if !c.Demo {
			return errors.New("config: EIDBRIDGE_MOBILEID_ENV=mock is demo-only")
		}
		c.Warnings = append(c.Warnings, "Mobile-ID uses the built-in fixture upstream (mock): synthetic identities only")
		return nil
	}
	u, err := url.Parse(m.BaseURL)
	if err != nil || u.Host == "" {
		return errors.New("config: EIDBRIDGE_MOBILEID_BASE_URL is invalid")
	}
	host := u.Hostname()
	if c.Demo {
		if !IsDemoHost(host) {
			return fmt.Errorf("config: demo mode refuses Mobile-ID host %s outside the demo allow-list", host)
		}
		if m.RPUUID != DemoMIDRPUUID || m.RPName != DemoRPName {
			return errors.New("config: demo mode uses the public Mobile-ID demo relying party only")
		}
	} else {
		if IsDemoHost(host) {
			return fmt.Errorf("config: production refuses demo host %s", host)
		}
		for _, sh := range m.StatusHosts {
			if IsDemoHost(sh) {
				return fmt.Errorf("config: production refuses demo host %s in EIDBRIDGE_MOBILEID_STATUS_HOSTS", sh)
			}
		}
		if m.RPUUID == DemoMIDRPUUID || m.RPName == DemoRPName {
			return errors.New("config: production refuses the public Mobile-ID demo relying-party identity")
		}
		if u.Scheme != "https" {
			return errors.New("config: production Mobile-ID base URL must be https")
		}
		if m.CertStatus != "ocsp" {
			return errors.New("config: production requires EIDBRIDGE_MOBILEID_CERT_STATUS=ocsp")
		}
		if len(m.PolicyOIDs) == 0 {
			return errors.New("config: production requires EIDBRIDGE_MOBILEID_POLICY_OIDS")
		}
	}
	if m.CertStatus != "ocsp" && m.CertStatus != "none" {
		return errors.New("config: EIDBRIDGE_MOBILEID_CERT_STATUS must be ocsp or none")
	}
	if m.CertStatus == "none" {
		c.Warnings = append(c.Warnings, "Mobile-ID certificate status checking is off (demo only)")
	}
	trust, err := smartid.LoadCADir(m.CADir)
	if err != nil {
		return fmt.Errorf("config: Mobile-ID: %w", err)
	}
	for _, crt := range trust.Certificates() {
		sum := sha256.Sum256(crt.Raw)
		_, isDemo := DemoCAFingerprints[hex.EncodeToString(sum[:])]
		switch {
		case !c.Demo && isDemo:
			return fmt.Errorf("config: production refuses demo CA %q (mixed trust)", crt.Subject.CommonName)
		case c.Demo && !isDemo:
			return fmt.Errorf("config: demo mode refuses non-demo CA %q (mixed trust)", crt.Subject.CommonName)
		}
	}
	m.Trust = trust
	return nil
}

func (c *Config) smartIDInvariants() error {
	s := &c.SmartID
	u, err := url.Parse(s.BaseURL)
	if err != nil || u.Host == "" {
		return errors.New("config: EIDBRIDGE_SMARTID_BASE_URL is invalid")
	}
	host := u.Hostname()
	switch {
	case c.Demo && s.Env == "production", !c.Demo && s.Env != "production":
		return fmt.Errorf("config: EIDBRIDGE_SMARTID_ENV=%s disagrees with mode %s", s.Env, c.Mode)
	case s.Env != "demo" && s.Env != "production" && s.Env != "mock":
		return errors.New("config: EIDBRIDGE_SMARTID_ENV must be demo, production or mock")
	}
	// Device text is validated in every mode, including the fixture upstream.
	if _, err := smartid.Interactions(s.DisplayText); err != nil {
		return fmt.Errorf("config: EIDBRIDGE_SMARTID_DISPLAY_TEXT: %w", err)
	}
	for _, cl := range c.Clients {
		for lang, txt := range cl.DisplayText {
			if _, err := smartid.Interactions(txt); err != nil {
				return fmt.Errorf("config: client %s display_text[%s]: %w", cl.ID, lang, err)
			}
		}
	}
	if s.Env == "mock" {
		if !c.Demo {
			return errors.New("config: EIDBRIDGE_SMARTID_ENV=mock is demo-only")
		}
		if h, _, err := net.SplitHostPort(c.MockListen); err != nil || (h != "127.0.0.1" && h != "localhost" && h != "::1") {
			return errors.New("config: EIDBRIDGE_MOCK_LISTEN must be a loopback address")
		}
		c.Warnings = append(c.Warnings, "Smart-ID uses the built-in fixture upstream (mock): synthetic identities only")
		return nil // trust comes from the in-process fixture PKI
	}
	if c.Demo {
		if s.Env == "demo" && !IsDemoHost(host) {
			return fmt.Errorf("config: demo mode refuses Smart-ID host %s outside the demo allow-list", host)
		}
		if IsProductionHost(host) {
			return errors.New("config: demo mode refuses production Smart-ID hosts")
		}
		if s.Env == "demo" && (s.RPUUID != DemoRPUUID || s.RPName != DemoRPName) {
			return errors.New("config: demo mode uses the public demo relying party only")
		}
	} else {
		if IsDemoHost(host) {
			return fmt.Errorf("config: production refuses demo host %s", host)
		}
		for _, sh := range s.StatusHosts {
			if IsDemoHost(sh) {
				return fmt.Errorf("config: production refuses demo host %s in EIDBRIDGE_SMARTID_STATUS_HOSTS", sh)
			}
		}
		if s.RPUUID == DemoRPUUID || s.RPUUID == DemoMIDRPUUID || s.RPName == DemoRPName {
			return errors.New("config: production refuses the public demo relying-party identity")
		}
		if u.Scheme != "https" {
			return errors.New("config: production Smart-ID base URL must be https")
		}
		if s.CertStatus != "ocsp" {
			return errors.New("config: production requires EIDBRIDGE_SMARTID_CERT_STATUS=ocsp")
		}
		if len(s.PolicyOIDs) == 0 {
			return errors.New("config: production requires EIDBRIDGE_SMARTID_POLICY_OIDS (Q-02)")
		}
	}
	if s.CertStatus != "ocsp" && s.CertStatus != "none" {
		return errors.New("config: EIDBRIDGE_SMARTID_CERT_STATUS must be ocsp or none")
	}
	if s.CertStatus == "none" {
		c.Warnings = append(c.Warnings, "Smart-ID certificate status checking is off (demo only)")
	}
	if s.CertLevel != smartid.LevelAdvanced && s.CertLevel != smartid.LevelQualified {
		return errors.New("config: EIDBRIDGE_SMARTID_CERT_LEVEL must be ADVANCED or QUALIFIED")
	}
	if len(s.Flows) == 0 {
		return errors.New("config: EIDBRIDGE_SMARTID_FLOWS is empty")
	}
	trust, err := smartid.LoadCADir(s.CADir)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}
	for _, crt := range trust.Certificates() {
		sum := sha256.Sum256(crt.Raw)
		_, isDemo := DemoCAFingerprints[hex.EncodeToString(sum[:])]
		switch {
		case !c.Demo && isDemo:
			return fmt.Errorf("config: production refuses demo CA %q (mixed trust)", crt.Subject.CommonName)
		case c.Demo && s.Env == "demo" && !isDemo:
			return fmt.Errorf("config: demo mode refuses non-demo CA %q (mixed trust)", crt.Subject.CommonName)
		}
	}
	s.Trust = trust
	return nil
}

func (c *Config) loadClients(env Getenv, root string) error {
	path := env("EIDBRIDGE_CLIENTS_FILE")
	if path == "" {
		if !c.Demo {
			return errors.New("config: production requires EIDBRIDGE_CLIENTS_FILE")
		}
		sec := env("EIDBRIDGE_DEMO_CLIENT_SECRET")
		if sec == "" {
			sec = "demo-client-secret-not-for-production-use"
		}
		ru := splitList(env("EIDBRIDGE_DEMO_REDIRECT_URIS"))
		if len(ru) == 0 {
			ru = []string{"http://localhost:8081/callback"}
		}
		c.Clients = []oidc.Client{{ID: "demo-rp", Secret: sec, AuthMethod: oidc.AuthBasic, RedirectURIs: ru, SubMode: "pairwise"}}
		return nil
	}
	if !filepath.IsAbs(path) && root != "" {
		path = filepath.Join(root, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: clients file: %w", err)
	}
	if err := json.Unmarshal(b, &c.Clients); err != nil {
		return fmt.Errorf("config: clients file: %w", err)
	}
	for i := range c.Clients {
		cl := &c.Clients[i]
		if strings.HasPrefix(cl.Secret, "file:") {
			sb, err := os.ReadFile(strings.TrimPrefix(cl.Secret, "file:"))
			if err != nil {
				return fmt.Errorf("config: client %s secret file: %w", cl.ID, err)
			}
			cl.Secret = strings.TrimSpace(string(sb))
		}
		if !c.Demo && cl.Secret == "demo-client-secret-not-for-production-use" {
			return errors.New("config: production refuses the demo client secret")
		}
	}
	return nil
}

func (c *Config) loadSubjects(env Getenv) error {
	path := env("EIDBRIDGE_SUB_KEY_FILE")
	if path == "" {
		if !c.Demo {
			return errors.New("config: production requires EIDBRIDGE_SUB_KEY_FILE (K_sub)")
		}
		k := make([]byte, 32)
		if _, err := randRead(k); err != nil {
			return err
		}
		c.Subjects = &oidc.Subjects{Keys: map[int][]byte{1: k}, Current: 1}
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("config: K_sub file: %w", err)
	}
	var f struct {
		Current int               `json:"current"`
		Keys    map[string]string `json:"keys"`
	}
	if err := json.Unmarshal(b, &f); err != nil || f.Current == 0 {
		return errors.New("config: K_sub file must be {\"current\":N,\"keys\":{\"N\":\"<base64>\"}} with a version set")
	}
	s := &oidc.Subjects{Keys: map[int][]byte{}, Current: f.Current}
	for v, k := range f.Keys {
		n, err := strconv.Atoi(v)
		raw, err2 := base64.StdEncoding.DecodeString(k)
		if err != nil || err2 != nil || len(raw) != 32 {
			return fmt.Errorf("config: K_sub version %q must be 32 bytes base64", v)
		}
		s.Keys[n] = raw
	}
	if m := env("EIDBRIDGE_SUB_MIGRATION"); m != "" {
		var mg struct {
			From, To, Days int
			Started        time.Time
			Clients        map[string]string
		}
		if err := json.Unmarshal([]byte(m), &mg); err != nil {
			return errors.New("config: EIDBRIDGE_SUB_MIGRATION is not valid JSON")
		}
		s.Migration = &oidc.Migration{From: mg.From, To: mg.To, Days: mg.Days, Started: mg.Started, Clients: mg.Clients}
	}
	if err := s.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	c.Subjects = s
	return nil
}

func splitList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// Markdown renders docs/configuration.md from Options.
func Markdown() string {
	var b strings.Builder
	b.WriteString("# Configuration\n\nGenerated from `internal/config` (`go run ./cmd/eidbridge config docs`); CI fails when this file and the code differ.\n\n")
	b.WriteString("Mode has no default. Demo mode uses the demo defaults below; production requires every variable marked required to be set explicitly. Startup fails on any invariant violation (architecture ADR-003 configuration invariants).\n\n")
	b.WriteString("| Variable | Demo default | Required in production | Bounds | Description |\n|---|---|---|---|---|\n")
	for _, o := range Options {
		req := "no"
		if o.ProdReq {
			req = "yes"
		}
		d := o.Demo
		if d == "" {
			d = "—"
		} else {
			d = "`" + d + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", o.Env, d, req, o.Bounds, o.Desc)
	}
	b.WriteString("\nMethod-specific variables for Web eID, the EUDI Wallet and RP API v2 are listed in their guides under [docs/methods](methods/).\n")
	b.WriteString("\n## Client display text\n\n" +
		"Each entry in the JSON array loaded from `EIDBRIDGE_CLIENTS_FILE` may include `display_text` (`clients[].display_text`), a map from ISO 639-1 language codes to device text:\n\n" +
		"```json\n[\n  {\n" +
		"    \"client_id\": \"portal\",\n" +
		"    \"client_secret\": \"file:/run/secrets/portal-client\",\n" +
		"    \"token_endpoint_auth_method\": \"client_secret_basic\",\n" +
		"    \"redirect_uris\": [\"https://portal.example/callback\"],\n" +
		"    \"sub_mode\": \"pairwise\",\n" +
		"    \"display_text\": {\n" +
		"      \"en\": \"Log in to Example Portal\",\n" +
		"      \"et\": \"Example Portal\"\n" +
		"    }\n  }\n]\n```\n\n" +
		"For Smart-ID v3 authentication (QR, same-device and notification), text is selected in this order:\n\n" +
		"1. This client's text for the selected UI language.\n" +
		"2. This client's English (`en`) text.\n" +
		"3. Global text for the selected UI language, if supplied to the method.\n" +
		"4. Global English text. Deployment configuration supplies this through `EIDBRIDGE_SMARTID_DISPLAY_TEXT`.\n\n" +
		"An English override is optional. A client without overrides keeps the global behavior; overrides from another client are never used. The selected UI language still controls the Smart-ID device-link language even when the text falls back to English.\n\n" +
		"Every configured entry must contain 1–60 Unicode characters (code points, not bytes). Startup validates all entries, including languages or clients that have not been used. These overrides apply only to Smart-ID v3 authentication; they do not change Mobile-ID, legacy Smart-ID v2 or signing text.\n" +
		"\n## Locale selection\n\n" +
		"The supported UI languages are `en`, `et`, `lv`, `lt` and `ru`. The first supported value in OIDC `ui_locales` wins. Otherwise, supported `Accept-Language` preferences are considered by descending positive quality (`q`) weight; an omitted weight is 1, ties keep header order, and `q=0` entries are ignored. Regional tags map to their supported primary language (for example, `et-EE` selects `et`).\n\n" +
		"If no supported preference remains, or the header cannot be parsed, the bridge uses `EIDBRIDGE_DEFAULT_LOCALE` (default `en`). The chosen locale is retained for the rendered flow and the method's start request.\n")
	return b.String()
}

// checkSigningCA keeps demo and production CA sets apart for the signing
// relay too (red-team #2 F2).
func (c *Config) checkSigningCA() error {
	if !c.SigningEnabled || c.SigningCADir == "" {
		return nil
	}
	trust, err := smartid.LoadCADir(c.SigningCADir)
	if err != nil {
		return fmt.Errorf("config: signing CAs: %w", err)
	}
	for _, crt := range trust.Certificates() {
		sum := sha256.Sum256(crt.Raw)
		if _, isDemo := DemoCAFingerprints[hex.EncodeToString(sum[:])]; isDemo && !c.Demo {
			return fmt.Errorf("config: production refuses demo CA %q (mixed trust)", crt.Subject.CommonName)
		}
	}
	return nil
}
