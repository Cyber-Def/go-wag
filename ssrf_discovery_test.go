package wag

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestIsPrivateOrReservedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254", // AWS/GCP/Azure metadata
		"100.64.0.1",      // CGNAT
		"0.0.0.0",
		"224.0.0.1",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"2002:7f00:0001::1", // 6to4
		"64:ff9b::7f00:1",   // NAT64
		"2001::1",           // Teredo
	}
	for _, raw := range blocked {
		addr := netip.MustParseAddr(raw)
		if !IsPrivateOrReservedIP(addr) {
			t.Errorf("expected %s to be blocked as private/reserved", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		addr := netip.MustParseAddr(raw)
		if IsPrivateOrReservedIP(addr) {
			t.Errorf("expected public IP %s to be allowed", raw)
		}
	}
}

func TestValidateSafeURLSSRFBlocking(t *testing.T) {
	blocked := []string{
		"",
		"http://example.com",
		"https://127.0.0.1/jwks",
		"https://localhost/jwks",
		"https://sub.localhost/jwks",
		"https://169.254.169.254/latest/meta-data/",
		"https://[::1]/jwks",
		"https://[::ffff:169.254.169.254]/jwks",
		"https://0177.0.0.1/jwks",
		"https://0x7f000001/jwks",
		"https://2130706433/jwks",
		"https://user:pass@example.com/jwks",
		"https://example.com/jwks#frag",
		"ftp://example.com/jwks",
	}
	for _, raw := range blocked {
		if _, err := ValidateSafeURL(raw, SafeURLOptions{}); err == nil {
			t.Errorf("expected ValidateSafeURL(%q) to fail", raw)
		}
	}

	if _, err := ValidateSafeURL("https://identity.anthropic.com/agents", SafeURLOptions{}); err != nil {
		t.Errorf("expected valid public HTTPS issuer to pass, got %v", err)
	}
	if _, err := ValidateSafeURL("http://127.0.0.1:8080/jwks", SafeURLOptions{AllowInsecureLocalhost: true}); err != nil {
		t.Errorf("expected localhost with AllowInsecureLocalhost=true to pass, got %v", err)
	}
	// Even with AllowInsecureLocalhost=true, cloud metadata must stay blocked!
	if _, err := ValidateSafeURL("http://169.254.169.254/latest", SafeURLOptions{AllowInsecureLocalhost: true}); err == nil {
		t.Error("cloud metadata must remain blocked even when AllowInsecureLocalhost=true")
	}
}

func TestBuildDiscoveryURLs(t *testing.T) {
	urls, err := BuildDiscoveryURLs("https://identity.anthropic.com/agents/", SafeURLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"https://identity.anthropic.com/.well-known/oauth-authorization-server/agents",
		"https://identity.anthropic.com/agents/.well-known/oauth-authorization-server",
		"https://identity.anthropic.com/agents/.well-known/openid-configuration",
	}
	if len(urls) != len(want) {
		t.Fatalf("got %v, want %v", urls, want)
	}
	for i := range want {
		if urls[i] != want[i] {
			t.Errorf("urls[%d] = %q, want %q", i, urls[i], want[i])
		}
	}
}

func TestDiscoverIssuerAndMismatchAndRedirect(t *testing.T) {
	var serverURL string
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL

	mux.HandleFunc("/.well-known/oauth-authorization-server/good", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ASMetadata{
			Issuer:        serverURL + "/%67ood/",
			JWKSURI:       serverURL + "/jwks.json",
			TokenEndpoint: serverURL + "/oauth/token",
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/mismatch", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ASMetadata{
			Issuer:  serverURL + "/evil-other-issuer",
			JWKSURI: serverURL + "/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, serverURL+"/.well-known/oauth-authorization-server/good", http.StatusFound)
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server/huge", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + serverURL + `/huge","pad":"` + strings.Repeat("x", int(DefaultMaxResponseBytes)+1024) + `"}`))
	})

	opts := DiscoveryOptions{SafeURLOptions: SafeURLOptions{AllowInsecureLocalhost: true}}

	issuer := serverURL + "/%67ood/"
	res, err := DiscoverIssuer(context.Background(), issuer, opts)
	if err != nil {
		t.Fatalf("DiscoverIssuer(good) failed: %v", err)
	}
	if res.JWKSURI != serverURL+"/jwks.json" {
		t.Fatalf("unexpected jwks_uri: %q", res.JWKSURI)
	}
	if res.Issuer != issuer || res.DiscoveryURL != serverURL+"/.well-known/oauth-authorization-server/%67ood" {
		t.Fatalf("unexpected issuer or discovery URL: %q, %q", res.Issuer, res.DiscoveryURL)
	}

	// RFC 8414 §3.3 strict issuer match
	_, err = DiscoverIssuer(context.Background(), serverURL+"/mismatch", opts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrIssuerMetadataMismatch {
		t.Fatalf("expected ErrIssuerMetadataMismatch, got %v", err)
	}

	// Redirect must be blocked by SSRF policy
	_, err = DiscoverIssuer(context.Background(), serverURL+"/redirect", opts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrSSRFBlocked {
		t.Fatalf("expected ErrSSRFBlocked on redirect, got %v", err)
	}

	// Oversized response > 256 KiB must be rejected
	_, err = DiscoverIssuer(context.Background(), serverURL+"/huge", opts)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrResponseTooLarge {
		t.Fatalf("expected ErrResponseTooLarge, got %v", err)
	}
}

func TestJWKSCacheSingleFlightAndKeyRotation(t *testing.T) {
	kp1, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := GenerateKeyPair(AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}

	var (
		hits        atomic.Int32
		currentKey  atomic.Pointer[JWK]
		unavailable atomic.Bool
	)
	currentKey.Store(&kp1.PublicJWK)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		if unavailable.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		time.Sleep(25 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(JWKS{Keys: []JWK{*currentKey.Load()}})
	}))
	defer ts.Close()

	now := time.Now().UTC()
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	cache := NewJWKSCache(JWKSCacheOptions{
		SafeURLOptions:  SafeURLOptions{AllowInsecureLocalhost: true},
		TTL:             5 * time.Minute,
		KidMissCooldown: 30 * time.Second,
		Now:             clock,
	})

	// 15 concurrent callers should coalesce into exactly 1 HTTP fetch.
	var wg sync.WaitGroup
	errs := make(chan error, 15)
	for range 15 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			set, err := cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", false)
			if err != nil {
				errs <- err
				return
			}
			if len(set.Keys) != 1 || set.Keys[0].KID != kp1.KID {
				errs <- NewError(ErrJWKSInvalid, "unexpected key")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent GetJWKS error: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected single-flight coalescing (1 HTTP hit), got %d", got)
	}

	// Rotate key at server and verify kid-miss forced refresh works.
	currentKey.Store(&kp2.PublicJWK)
	set, err := cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", true)
	if err != nil {
		t.Fatalf("forced refresh failed: %v", err)
	}
	if set.Keys[0].KID != kp2.KID {
		t.Fatalf("expected rotated key %q, got %q", kp2.KID, set.Keys[0].KID)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected 2 HTTP hits after forced refresh, got %d", got)
	}

	// Immediate second forced refresh within cooldown must NOT hit network.
	_, err = cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected cooldown to block second refresh (2 hits), got %d", got)
	}

	// An unsuccessful forced refresh also starts a cooldown.
	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()

	unavailable.Store(true)
	_, err = cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", true)
	if ve, ok := AsVerificationError(err); !ok || ve.Code != ErrJWKSUnavailable {
		t.Fatalf("expected JWKS unavailable, got %v", err)
	}
	set, err = cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", true)
	if err != nil || len(set.Keys) != 1 || set.Keys[0].KID != kp2.KID {
		t.Fatalf("expected cached key during cooldown, got %v, %v", set, err)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("expected 3 HTTP hits during cooldown, got %d", got)
	}

	unavailable.Store(false)
	clockMu.Lock()
	now = now.Add(31 * time.Second)
	clockMu.Unlock()

	_, err = cache.GetJWKS(context.Background(), ts.URL, ts.URL+"/jwks", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 4 {
		t.Fatalf("expected 4 HTTP hits after cooldown elapsed, got %d", got)
	}
}
