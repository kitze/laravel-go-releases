package releases_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	releases "github.com/kitze/laravel-go-releases"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func TestSemverParsingComparisonAndSorting(t *testing.T) {
	t.Parallel()

	if !releases.SemverGT("1.2.0", "1.2.0-beta.1") {
		t.Fatal("stable 1.2.0 must be > 1.2.0-beta.1")
	}
	if !releases.SemverGT("1.2.0-beta.10", "1.2.0-beta.2") {
		t.Fatal("numeric prerelease 10 must be > 2")
	}
	if !releases.SemverGT("v2.0.0", "1.99.99") {
		t.Fatal("v2.0.0 must be > 1.99.99")
	}
	if releases.SemverGT("1.0.0", "1.0.0") {
		t.Fatal("equal versions must not be GT")
	}
	if releases.SemverGT("not-semver", "1.0.0") {
		t.Fatal("invalid semver must return false")
	}
	if _, ok := releases.ParseSemver("1.2.3-alpha..1"); ok {
		t.Fatal("empty prerelease identifier must fail parsing")
	}

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	sorted := releases.SortReleasesByVersionDesc([]releases.Release{
		{Version: "1.0.0-alpha.1", PublishedAt: now},
		{Version: "1.0.0", PublishedAt: now.Add(-time.Hour)},
		{Version: "1.0.0-beta.2", PublishedAt: now},
		{Version: "nightly", PublishedAt: now.Add(time.Hour)},
		{Version: "2.0.0", PublishedAt: now.Add(-2 * time.Hour)},
	})
	want := []string{"2.0.0", "1.0.0", "1.0.0-beta.2", "1.0.0-alpha.1", "nightly"}
	for i, w := range want {
		if sorted[i].Version != w {
			t.Fatalf("sorted[%d] = %q, want %q (all=%v)", i, sorted[i].Version, w, sorted)
		}
	}
}

func TestChannelCascadeAndDevTokens(t *testing.T) {
	t.Parallel()

	if got := releases.GetReleaseChannel("v1.0.0"); got != releases.ChannelStable {
		t.Fatalf("v1.0.0 channel = %q", got)
	}
	if got := releases.GetReleaseChannel("v1.0.0-beta.1"); got != releases.ChannelBeta {
		t.Fatalf("beta channel = %q", got)
	}
	if got := releases.GetReleaseChannel("v1.0.0-rc.2"); got != releases.ChannelBeta {
		t.Fatalf("rc channel = %q", got)
	}
	if got := releases.GetReleaseChannel("v1.0.0-alpha.1"); got != releases.ChannelAlpha {
		t.Fatalf("alpha channel = %q", got)
	}
	if got := releases.GetReleaseChannel("v1.0.0-dev.42"); got != releases.ChannelDev {
		t.Fatalf("dev channel = %q", got)
	}

	// Channel cascade: ALPHA sees STABLE + BETA + ALPHA when enabled, DEV is isolated.
	cands := releases.GetCandidateChannels(releases.ChannelAlpha, releases.ChannelOptions{EnableBeta: true, EnableAlpha: true})
	if strings.Join(cands, ",") != "STABLE,BETA,ALPHA" {
		t.Fatalf("alpha cascade = %v", cands)
	}
	candsBetaDisabled := releases.GetCandidateChannels(releases.ChannelAlpha, releases.ChannelOptions{EnableBeta: false, EnableAlpha: true})
	if strings.Join(candsBetaDisabled, ",") != "STABLE,ALPHA" {
		t.Fatalf("alpha cascade without beta = %v", candsBetaDisabled)
	}
	devCands := releases.GetCandidateChannels(releases.ChannelDev, releases.ChannelOptions{EnableBeta: true, EnableAlpha: true})
	if strings.Join(devCands, ",") != "DEV" {
		t.Fatalf("DEV must stay strictly isolated, got %v", devCands)
	}

	// Private rfdev_ token generation, hashing, Bearer extraction, and constant-time verify.
	tok, err := releases.GenerateDevChannelToken()
	if err != nil {
		t.Fatalf("GenerateDevChannelToken: %v", err)
	}
	if !strings.HasPrefix(tok, releases.DevTokenPrefix) {
		t.Fatalf("expected %q prefix, got %q", releases.DevTokenPrefix, tok)
	}
	hash := releases.HashDevChannelToken(tok)
	if len(hash) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d", len(hash))
	}
	extracted := releases.ReadBearerToken("Bearer " + tok)
	if !releases.IsDevChannelAuthorized(hash, extracted) {
		t.Fatal("valid dev token must authorize")
	}
	if releases.IsDevChannelAuthorized(hash, tok+"tampered") {
		t.Fatal("tampered dev token must fail")
	}
	if releases.IsDevChannelAuthorized("not-hex", tok) {
		t.Fatal("malformed stored hash must fail")
	}
}

func TestSparkleAppcastXMLAndEdSignatureValidation(t *testing.T) {
	t.Parallel()

	rawSig := make([]byte, 64)
	for i := range rawSig {
		rawSig[i] = byte(i + 1)
	}
	validSig := base64.StdEncoding.EncodeToString(rawSig)

	if parsed := releases.ParseEdSignature(`sparkle:edSignature="` + validSig + `" length="42"`); parsed != validSig {
		t.Fatalf("ParseEdSignature attribute failed: got %q", parsed)
	}
	if parsed := releases.ParseEdSignature("short-invalid"); parsed != "" {
		t.Fatalf("invalid EdDSA signature must return empty, got %q", parsed)
	}

	if got := releases.ComputeSparkleVersion("1.0.16", releases.SparkleStrategySemver); got != "1.0.16" {
		t.Fatalf("SEMVER stable = %q", got)
	}
	if got := releases.ComputeSparkleVersion("1.0.16-beta.2", releases.SparkleStrategySemver); got != "1.0.16b2" {
		t.Fatalf("SEMVER beta = %q", got)
	}
	if got := releases.ComputeSparkleVersion("1.0.16-rc.300", releases.SparkleStrategyNumericBuild); got != "10016fc255" {
		t.Fatalf("NUMERIC_BUILD rc clamped = %q", got)
	}
	if got := releases.ComputeSparkleVersion("1.9.0", releases.SparkleStrategyNumericBuild); got != "10900" {
		t.Fatalf("NUMERIC_BUILD stable = %q", got)
	}

	// Auto-generated GitHub changelog-only notes must be suppressed.
	if got := releases.GetRenderableReleaseNotes("## What's Changed\n**Full Changelog**: https://github.com/a/b/compare/v1...v2"); got != "" {
		t.Fatalf("expected changelog-only notes to be suppressed, got %q", got)
	}

	pub := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rels := []releases.Release{
		{
			Version:     "2.0.0",
			Channel:     releases.ChannelStable,
			Notes:       "## Highlights\n- Faster updates\n- Supports `]]> ` safely",
			PublishedAt: pub,
			IsEnabled:   true,
			Assets: []releases.Asset{
				{Name: "App-2.0.0-mac.zip", Platform: releases.PlatformDarwin, Size: 5000, ContentType: "application/zip", DownloadURL: "https://cdn.example.com/2.zip"},
			},
		},
		{
			Version:      "1.9.0",
			Channel:      releases.ChannelStable,
			Notes:        "## What's Changed\n- Signed release",
			PublishedAt:  pub.Add(-24 * time.Hour),
			IsEnabled:    true,
			ChangelogURL: "https://example.com/changelog/1.9.0",
			Assets: []releases.Asset{
				{Name: "App-1.9.0-mac.dmg", Platform: releases.PlatformDarwin, Size: 3000, DownloadURL: "https://cdn.example.com/1.dmg", EdSignature: validSig},
				{Name: "App-1.9.0-mac.zip", Platform: releases.PlatformDarwin, Size: 4000, ContentType: "application/zip", DownloadURL: "https://cdn.example.com/1.zip", EdSignature: validSig},
			},
		},
	}

	xmlStrict := releases.GenerateAppcastXML(rels, releases.SparkleAppcastOptions{
		Title:                "MyApp",
		Link:                 "https://example.com/myapp",
		MinimumSystemVersion: "14.0",
		VersionStrategy:      releases.SparkleStrategyNumericBuild,
		RequireEdSignature:   true,
		AssetURLFunc: func(rel releases.Release, asset releases.Asset) string {
			return "https://dl.example.com/" + rel.Version + "/" + asset.Name
		},
	})

	if strings.Contains(xmlStrict, "2.0.0") {
		t.Fatalf("unsigned 2.0.0 must be omitted when RequireEdSignature=true:\n%s", xmlStrict)
	}
	for _, must := range []string{
		`sparkle:version="10900"`,
		`sparkle:shortVersionString="1.9.0"`,
		`<sparkle:minimumSystemVersion>14.0</sparkle:minimumSystemVersion>`,
		`<sparkle:releaseNotesLink>https://example.com/changelog/1.9.0</sparkle:releaseNotesLink>`,
		`url="https://dl.example.com/1.9.0/App-1.9.0-mac.zip"`,
		`sparkle:edSignature="` + validSig + `"`,
	} {
		if !strings.Contains(xmlStrict, must) {
			t.Fatalf("appcast missing %q:\n%s", must, xmlStrict)
		}
	}

	// Verify well-formed XML including CDATA escaping on permissive feed.
	xmlAll := releases.GenerateAppcastXML(rels, releases.SparkleAppcastOptions{
		Title: "MyApp & Co",
		Link:  "https://example.com",
	})
	var doc any
	if err := xml.Unmarshal([]byte(xmlAll), &doc); err != nil {
		t.Fatalf("generated appcast XML is not well-formed: %v\n%s", err, xmlAll)
	}
}

func TestElectronFeedsSquirrelAndSHA512Parser(t *testing.T) {
	t.Parallel()

	sha := base64.StdEncoding.EncodeToString(make([]byte, 64))
	pub := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	rels := []releases.Release{
		{
			Version:     "1.2.3",
			Channel:     releases.ChannelStable,
			Notes:       "Bug fixes & 'quotes'",
			PublishedAt: pub,
			IsEnabled:   true,
			Assets: []releases.Asset{
				{Name: "App-1.2.3-mac-arm64.zip", Platform: releases.PlatformDarwin, Arch: "arm64", Size: 12345, SHA512: sha, DownloadURL: "https://cdn.example.com/mac.zip"},
				{Name: "App-Setup-1.2.3.exe", Platform: releases.PlatformWindows, Arch: "x64", Size: 23456, SHA512: sha, DownloadURL: "https://cdn.example.com/win.exe"},
				{Name: "App-1.2.3.AppImage", Platform: releases.PlatformLinux, Arch: "x64", Size: 34567, SHA512: sha, DownloadURL: "https://cdn.example.com/linux.AppImage"},
			},
		},
	}

	macYml, rel, err := releases.GenerateLatestYmlForFilename("latest-mac.yml", rels, releases.ChannelOptions{}, "")
	if err != nil || rel == nil || rel.Version != "1.2.3" || !strings.Contains(macYml, "path: App-1.2.3-mac-arm64.zip") {
		t.Fatalf("latest-mac.yml failed: err=%v out=%s", err, macYml)
	}
	parsed := releases.ParseElectronBuilderYmlSHA512(macYml)
	if parsed["App-1.2.3-mac-arm64.zip"] != sha {
		t.Fatalf("ParseElectronBuilderYmlSHA512 mismatch: %v", parsed)
	}

	winYml, _, err := releases.GenerateLatestYmlForFilename("latest.yml", rels, releases.ChannelOptions{}, "")
	if err != nil || !strings.Contains(winYml, "path: App-Setup-1.2.3.exe") {
		t.Fatalf("latest.yml failed: err=%v out=%s", err, winYml)
	}

	linuxYml, _, err := releases.GenerateLatestYmlForFilename("latest-linux.yml", rels, releases.ChannelOptions{}, "")
	if err != nil || !strings.Contains(linuxYml, "path: App-1.2.3.AppImage") {
		t.Fatalf("latest-linux.yml failed: err=%v out=%s", err, linuxYml)
	}

	// Squirrel update check: older client gets update JSON, current client gets nil (204).
	upd, _, err := releases.ResolveSquirrelUpdate(rels, "1.2.0", releases.ReleaseRequest{
		Platform: releases.PlatformDarwin,
		Arch:     "arm64",
		Channel:  releases.ChannelStable,
	}, nil)
	if err != nil || upd == nil || upd.Name != "1.2.3" || upd.URL != "https://cdn.example.com/mac.zip" {
		t.Fatalf("ResolveSquirrelUpdate upgrade failed: upd=%+v err=%v", upd, err)
	}
	upToDate, _, err := releases.ResolveSquirrelUpdate(rels, "1.2.3", releases.ReleaseRequest{
		Platform: releases.PlatformDarwin,
		Arch:     "arm64",
	}, nil)
	if err != nil || upToDate != nil {
		t.Fatalf("expected nil update when already current, got %+v err=%v", upToDate, err)
	}

	// Security file classification (F7).
	if releases.ClassifyUpdateFile("../secret.env") != "" {
		t.Fatal("path traversal must be blocked")
	}
	if releases.ClassifyUpdateFile("latest-mac.yml") != "metadata" || releases.ClassifyUpdateFile("App.zip") != "artifact" {
		t.Fatal("unexpected classification")
	}
	if releases.IsUpdateFileServable("App.zip", true, false) {
		t.Fatal("untracked artifact must be blocked when license required")
	}
	if !releases.IsUpdateFileServable("latest-mac.yml", true, false) {
		t.Fatal("metadata files remain servable")
	}
}

func TestSyncGateConcurrencyAndWebhookVerification(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	g := releases.NewSyncGate(5*time.Minute, 10*time.Minute, 10*time.Minute)
	g.SetClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	// Race 16 goroutines on TryStart for same app -> exactly 1 wins.
	var winners atomic.Int32
	var winTok atomic.Int64
	var wg sync.WaitGroup
	wg.Add(16)
	for range 16 {
		go func() {
			defer wg.Done()
			if ok, tok, _, _ := g.TryStart("app-1"); ok {
				winners.Add(1)
				winTok.Store(tok)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 TryStart winner, got %d", winners.Load())
	}

	// Wrong token Finish returns false.
	if g.Finish("app-1", winTok.Load()+999, true) {
		t.Fatal("stale token Finish must return false")
	}
	// Failure sets 10m cooldown.
	if !g.Finish("app-1", winTok.Load(), false) {
		t.Fatal("valid Finish must return true")
	}

	mu.Lock()
	now = now.Add(6 * time.Minute)
	mu.Unlock()
	if ok, _, reason, _ := g.TryStart("app-1"); ok || reason != releases.RefusalCooldown {
		t.Fatalf("expected RefusalCooldown, got ok=%v reason=%v", ok, reason)
	}

	mu.Lock()
	now = now.Add(5 * time.Minute)
	mu.Unlock()
	ok, tok2, _, _ := g.TryStart("app-1")
	if !ok {
		t.Fatal("expected start after cooldown expired")
	}
	g.Finish("app-1", tok2, true)

	// Within 5m minInterval -> RefusalMinInterval.
	mu.Lock()
	now = now.Add(2 * time.Minute)
	mu.Unlock()
	if ok, _, reason, _ := g.TryStart("app-1"); ok || reason != releases.RefusalMinInterval {
		t.Fatalf("expected RefusalMinInterval, got ok=%v reason=%v", ok, reason)
	}

	// GitHub webhook HMAC-SHA256 verification.
	body := []byte(`{"action":"published"}`)
	mac := hmac.New(sha256.New, []byte("gh-secret"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !releases.VerifyGitHubWebhookSignature(body, sig, "gh-secret") {
		t.Fatal("valid GitHub webhook signature must verify")
	}
	if releases.VerifyGitHubWebhookSignature(body, sig, "wrong") {
		t.Fatal("wrong secret must fail")
	}
}

func TestFramingSafeStreamingRangesAndGitHubRedirect(t *testing.T) {
	t.Parallel()

	payload := []byte("0123456789abcdefghijklmnopqrstuvwxyz")

	// 1. Range request on ServeBytes (206 Partial Content).
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/download/app.zip", nil)
	req.Header.Set("Range", "bytes=10-15")
	releases.ServeBytes(rec, req, payload, releases.StreamOptions{Filename: "app.zip", ContentType: "application/zip"})
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("expected 206, got %d", rec.Code)
	}
	if rec.Body.String() != "abcdef" || rec.Header().Get("Content-Length") != "6" || rec.Header().Get("Content-Range") != "bytes 10-15/36" {
		t.Fatalf("unexpected 206 response: body=%q cl=%q cr=%q", rec.Body.String(), rec.Header().Get("Content-Length"), rec.Header().Get("Content-Range"))
	}

	// 2. Suffix byte range bytes=-4.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/download/app.zip", nil)
	req2.Header.Set("Range", "bytes=-4")
	releases.ServeBytes(rec2, req2, payload, releases.StreamOptions{Filename: "app.zip"})
	if rec2.Code != http.StatusPartialContent || rec2.Body.String() != "wxyz" {
		t.Fatalf("unexpected suffix range: code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// 3. Out-of-bounds range -> 416.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/download/app.zip", nil)
	req3.Header.Set("Range", "bytes=999-1000")
	releases.ServeBytes(rec3, req3, payload, releases.StreamOptions{Filename: "app.zip"})
	if rec3.Code != http.StatusRequestedRangeNotSatisfiable || rec3.Header().Get("Content-Range") != "bytes */36" {
		t.Fatalf("expected 416, got code=%d cr=%q", rec3.Code, rec3.Header().Get("Content-Range"))
	}

	// 4. Upstream compressed response MUST NOT emit Content-Length; 206 derives length from Content-Range.
	dstCompressed := http.Header{}
	releases.ApplyProxyDownloadHeaders(dstCompressed, http.StatusOK, http.Header{
		"Content-Encoding": {"gzip"},
		"Content-Length":   {"123"},
	}, releases.StreamOptions{FallbackSize: 999})
	if dstCompressed.Get("Content-Length") != "" {
		t.Fatalf("compressed upstream must omit Content-Length, got %q", dstCompressed.Get("Content-Length"))
	}

	dstPartial := http.Header{}
	releases.ApplyProxyDownloadHeaders(dstPartial, http.StatusPartialContent, http.Header{
		"Content-Range": {"bytes 0-9/100"},
	}, releases.StreamOptions{FallbackSize: 100})
	if dstPartial.Get("Content-Length") != "10" {
		t.Fatalf("206 must derive Content-Length=10 from Content-Range, got %q", dstPartial.Get("Content-Length"))
	}

	// 5. FetchGitHubAssetStream strips Authorization header on 302 CDN redirect & falls back on HEAD 405.
	var cdnGotAuth string
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnGotAuth = r.Header.Get("Authorization")
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Length", "5")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello"))
	}))
	defer cdnSrv.Close()

	var ghGotAuth string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghGotAuth = r.Header.Get("Authorization")
		http.Redirect(w, r, cdnSrv.URL+"/signed-blob", http.StatusFound)
	}))
	defer ghSrv.Close()

	resp, err := releases.FetchGitHubAssetStream(context.Background(), ghSrv.URL+"/assets/1", "ghp_secret", "Bearer", "", http.MethodHead, nil)
	if err != nil {
		t.Fatalf("FetchGitHubAssetStream: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if ghGotAuth != "Bearer ghp_secret" {
		t.Fatalf("GitHub API should receive Authorization, got %q", ghGotAuth)
	}
	if cdnGotAuth != "" {
		t.Fatalf("CDN MUST NOT receive GitHub Authorization header, got %q", cdnGotAuth)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "hello" {
		t.Fatalf("unexpected CDN response: status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestLaravelPackageAndWebHelpers(t *testing.T) {
	t.Parallel()

	env := config.NewEnv(map[string]string{
		"APP_ENV":                            "testing",
		"APP_KEY":                            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER":                     "memory",
		"CACHE_STORE":                        "memory",
		"RELEASES_SYNC_MIN_INTERVAL_SECONDS": "60",
	})
	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Packages: []laravel.Package{
			releases.New(),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/appcast.xml", func(r *web.Request) *web.Response {
					if releases.SyncGateFrom(r) == nil || releases.From(r) == nil {
						return web.Abort(http.StatusInternalServerError)
					}
					xmlBody := releases.GenerateAppcastXML(nil, releases.SparkleAppcastOptions{Title: "Demo", Link: "https://example.com"})
					return releases.AppcastResponse(xmlBody, time.Minute)
				})
				route.Get("/bin", releases.StreamBytesHandler(func(r *http.Request) ([]byte, releases.StreamOptions, error) {
					return []byte("binary-payload"), releases.StreamOptions{Filename: "demo.zip", ContentType: "application/zip"}, nil
				}))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	// Test appcast route + SyncGate service resolution.
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/appcast.xml", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/xml") {
		t.Fatalf("appcast response: code=%d ct=%q body=%s", rec.Code, rec.Header().Get("Content-Type"), rec.Body.String())
	}

	// Test Laravel StreamBytesHandler with Range header.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://localhost/bin", nil)
	req2.Header.Set("Range", "bytes=0-5")
	app.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusPartialContent || rec2.Body.String() != "binary" {
		t.Fatalf("stream handler 206 failed: code=%d body=%q", rec2.Code, rec2.Body.String())
	}
}
