package releases_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	releases "github.com/kitze/laravel-go-releases"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"gopkg.in/yaml.v3"
)

func makeValidSHA512(seed byte) string {
	b := make([]byte, 64)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestZeroValueStreamOptionsChunkedUpstream(t *testing.T) {
	t.Parallel()

	want := "chunked-release-binary-payload-without-content-length"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, want[:15])
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, want[15:])
	}))
	defer upstream.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := http.Get(upstream.URL)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		if err := releases.ProxyUpstreamResponse(w, r, resp, releases.StreamOptions{}); err != nil {
			t.Errorf("ProxyUpstreamResponse failed: %v", err)
		}
	}))
	defer proxy.Close()

	resp, err := http.Get(proxy.URL)
	if err != nil {
		t.Fatalf("GET proxy: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(got) != want {
		t.Fatalf("body = %q, want %q", string(got), want)
	}
	if resp.Header.Get("Content-Length") == "0" {
		t.Fatalf("must not emit Content-Length: 0 for unknown upstream length")
	}

	// Explicit zero fallback is still supported via FallbackSizeKnown.
	dst := http.Header{}
	releases.ApplyProxyDownloadHeaders(dst, http.StatusOK, http.Header{}, releases.StreamOptions{
		FallbackSize:      0,
		FallbackSizeKnown: true,
	})
	if dst.Get("Content-Length") != "0" {
		t.Fatalf("explicit FallbackSizeKnown=true should emit Content-Length: 0, got %q", dst.Get("Content-Length"))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestFetchGitHubAssetStreamHeaderOnlyTimeout(t *testing.T) {
	t.Parallel()

	// 1. Direct 200 response whose body takes longer than HeaderTimeout MUST succeed.
	slowBodySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "part1-")
		if flusher != nil {
			flusher.Flush()
		}
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "part2")
	}))
	defer slowBodySrv.Close()

	resp, err := releases.FetchGitHubAssetStream(
		context.Background(),
		slowBodySrv.URL,
		"tok",
		"Bearer",
		"",
		http.MethodGet,
		&releases.GitHubStreamOptions{HeaderTimeout: 60 * time.Millisecond},
	)
	if err != nil {
		t.Fatalf("slow-body direct response should succeed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("reading slow body failed: %v", err)
	}
	if string(body) != "part1-part2" {
		t.Fatalf("body = %q, want %q", string(body), "part1-part2")
	}

	// 2. CDN redirect whose response headers exceed HeaderTimeout MUST fail.
	slowCDNSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
		}
	}))
	defer slowCDNSrv.Close()

	ghRedirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, slowCDNSrv.URL+"/asset", http.StatusFound)
	}))
	defer ghRedirSrv.Close()

	if resp2, err := releases.FetchGitHubAssetStream(
		context.Background(),
		ghRedirSrv.URL,
		"tok",
		"Bearer",
		"",
		http.MethodGet,
		&releases.GitHubStreamOptions{HeaderTimeout: 60 * time.Millisecond},
	); err == nil {
		_ = resp2.Body.Close()
		t.Fatal("expected timeout when CDN response headers exceed HeaderTimeout")
	}

	// 3. Custom non-*http.Transport RoundTripper enforces header-only timeout and allows slow body.
	customRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/slow-headers" {
			select {
			case <-time.After(250 * time.Millisecond):
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("late"))}, nil
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		pr, pw := io.Pipe()
		go func() {
			defer pw.Close()
			_, _ = pw.Write([]byte("custom-"))
			time.Sleep(120 * time.Millisecond)
			if r.Context().Err() != nil {
				_ = pw.CloseWithError(r.Context().Err())
				return
			}
			_, _ = pw.Write([]byte("ok"))
		}()
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: pr}, nil
	})

	if resp3, err := releases.FetchGitHubAssetStream(
		context.Background(),
		"https://example.invalid/slow-headers",
		"",
		"",
		"",
		http.MethodGet,
		&releases.GitHubStreamOptions{HeaderTimeout: 50 * time.Millisecond, Transport: customRT},
	); err == nil {
		_ = resp3.Body.Close()
		t.Fatal("expected timeout for custom RoundTripper slow headers")
	}

	resp4, err := releases.FetchGitHubAssetStream(
		context.Background(),
		"https://example.invalid/slow-body",
		"",
		"",
		"",
		http.MethodGet,
		&releases.GitHubStreamOptions{HeaderTimeout: 50 * time.Millisecond, Transport: customRT},
	)
	if err != nil {
		t.Fatalf("custom RoundTripper slow body should succeed: %v", err)
	}
	b4, err := io.ReadAll(resp4.Body)
	_ = resp4.Body.Close()
	if err != nil || string(b4) != "custom-ok" {
		t.Fatalf("custom RoundTripper body = %q, err = %v", string(b4), err)
	}
}

func TestProxyCompressedUpstreamPreservesEncodingEndToEnd(t *testing.T) {
	t.Parallel()

	want := "uncompressed-installer-binary-contents-1234567890"
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	_, _ = gzw.Write([]byte(want))
	_ = gzw.Close()
	compressed := gzBuf.Bytes()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(compressed)
	}))
	defer upstream.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upReq, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, upstream.URL, nil)
		upReq.Header.Set("Accept-Encoding", "gzip")
		tr := &http.Transport{DisableCompression: true}
		defer tr.CloseIdleConnections()
		upResp, err := (&http.Client{Transport: tr}).Do(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer upResp.Body.Close()
		_ = releases.ProxyUpstreamResponse(w, r, upResp, releases.StreamOptions{Filename: "app.dmg", FallbackSize: 99999})
	}))
	defer proxy.Close()

	// Disable client auto-decompression to inspect raw wire headers and decompress explicitly.
	rawClient := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	defer rawClient.CloseIdleConnections()
	rawResp, err := rawClient.Get(proxy.URL)
	if err != nil {
		t.Fatalf("GET proxy raw: %v", err)
	}
	defer rawResp.Body.Close()
	if rawResp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", rawResp.Header.Get("Content-Encoding"))
	}
	if rawResp.Header.Get("Content-Length") == "99999" {
		t.Fatalf("must not emit FallbackSize as Content-Length for compressed upstream")
	}
	gzr, err := gzip.NewReader(rawResp.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	decoded, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	if string(decoded) != want {
		t.Fatalf("decoded artifact = %q, want %q", string(decoded), want)
	}
}

type failingReader struct {
	data []byte
	sent bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, f.data)
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func (f *failingReader) Close() error { return nil }

func TestProxyStreamHandlerNilAndTruncatedStreamAbort(t *testing.T) {
	t.Parallel()

	var reported atomic.Int32
	env := config.NewEnv(map[string]string{
		"APP_ENV":        "testing",
		"APP_KEY":        "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"SESSION_DRIVER": "memory",
		"CACHE_STORE":    "memory",
	})
	app, err := laravel.New(laravel.Options{
		Env:    env,
		Config: config.FromEnv(env),
		Errors: web.Errors{
			Report: func(ctx context.Context, err error) {
				reported.Add(1)
			},
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/nil-resp", releases.ProxyStreamHandler(func(r *http.Request) (*http.Response, releases.StreamOptions, error) {
					return nil, releases.StreamOptions{}, nil
				}))
				route.Get("/truncated", releases.ProxyStreamHandler(func(r *http.Request) (*http.Response, releases.StreamOptions, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {"application/octet-stream"}},
						Body:       &failingReader{data: bytes.Repeat([]byte("A"), 64*1024)},
					}, releases.StreamOptions{}, nil
				}))
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	defer app.Close()

	srv := httptest.NewServer(app)
	defer srv.Close()

	// 1. Nil upstream response without error -> HTTP 502 Bad Gateway.
	respNil, err := http.Get(srv.URL + "/nil-resp")
	if err != nil {
		t.Fatalf("GET /nil-resp: %v", err)
	}
	_ = respNil.Body.Close()
	if respNil.StatusCode != http.StatusBadGateway {
		t.Fatalf("/nil-resp status = %d, want 502", respNil.StatusCode)
	}

	// 2. Truncated chunked stream -> client MUST observe an incomplete transfer error.
	respTrunc, err := http.Get(srv.URL + "/truncated")
	if err != nil {
		t.Fatalf("GET /truncated: %v", err)
	}
	_, readErr := io.ReadAll(respTrunc.Body)
	_ = respTrunc.Body.Close()
	if readErr == nil {
		t.Fatal("expected client to observe incomplete transfer error on truncated stream, got nil")
	}
	if reported.Load() == 0 {
		t.Fatal("expected truncated stream error to be reported via Laravel error reporter")
	}
}

func TestElectronFeedArchOrderingChecksumsAndMultilineNotes(t *testing.T) {
	t.Parallel()

	shaX64 := makeValidSHA512(1)
	shaArm64 := makeValidSHA512(2)
	pub := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	x64Asset := releases.Asset{
		Name: "App-2.0.0-x64.AppImage", Platform: releases.PlatformLinux, Arch: "x64",
		Size: 1000, SHA512: shaX64,
	}
	arm64Asset := releases.Asset{
		Name: "App-2.0.0-arm64.AppImage", Platform: releases.PlatformLinux, Arch: "arm64",
		Size: 2000, SHA512: shaArm64,
	}

	for _, tc := range []struct {
		name   string
		assets []releases.Asset
	}{
		{"x64-first", []releases.Asset{x64Asset, arm64Asset}},
		{"arm64-first", []releases.Asset{arm64Asset, x64Asset}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rels := []releases.Release{{
				Version: "2.0.0", Channel: releases.ChannelStable, PublishedAt: pub, IsEnabled: true,
				Assets: tc.assets,
			}}
			yml, _, err := releases.GenerateLatestYmlForFilename("latest-linux-arm64.yml", rels, releases.ChannelOptions{}, "")
			if err != nil {
				t.Fatalf("GenerateLatestYmlForFilename: %v", err)
			}
			var decoded struct {
				Path   string `yaml:"path"`
				SHA512 string `yaml:"sha512"`
				Files  []struct {
					URL    string `yaml:"url"`
					SHA512 string `yaml:"sha512"`
				} `yaml:"files"`
			}
			if err := yaml.Unmarshal([]byte(yml), &decoded); err != nil {
				t.Fatalf("yaml.Unmarshal: %v\n%s", err, yml)
			}
			if decoded.Path != arm64Asset.Name || decoded.SHA512 != shaArm64 {
				t.Fatalf("arm64 feed primary = (%q, %q), want (%q, %q)", decoded.Path, decoded.SHA512, arm64Asset.Name, shaArm64)
			}
			if len(decoded.Files) != 1 || decoded.Files[0].URL != arm64Asset.Name || decoded.Files[0].SHA512 != shaArm64 {
				t.Fatalf("arm64 feed files = %+v, want only arm64 asset", decoded.Files)
			}
		})
	}

	// Missing primary checksum -> error.
	relNoPrimary := releases.Release{
		Version: "1.0.0", Channel: releases.ChannelStable, PublishedAt: pub, IsEnabled: true,
		Assets: []releases.Asset{
			{Name: "App-1.0.0-mac.zip", Platform: releases.PlatformDarwin, Size: 100},
		},
	}
	if _, err := releases.GenerateLatestMacYml(relNoPrimary, relNoPrimary.Assets); !errors.Is(err, releases.ErrMissingChecksum) {
		t.Fatalf("missing primary checksum: got err=%v, want ErrMissingChecksum", err)
	}

	// Missing secondary checksum -> error.
	relNoSecondary := releases.Release{
		Version: "1.0.0", Channel: releases.ChannelStable, PublishedAt: pub, IsEnabled: true,
		Assets: []releases.Asset{
			{Name: "App-1.0.0-mac.zip", Platform: releases.PlatformDarwin, Size: 100, SHA512: shaX64},
			{Name: "App-1.0.0-mac.dmg", Platform: releases.PlatformDarwin, Size: 200, SHA512: ""},
		},
	}
	if _, err := releases.GenerateLatestMacYml(relNoSecondary, relNoSecondary.Assets); !errors.Is(err, releases.ErrMissingChecksum) {
		t.Fatalf("missing secondary checksum: got err=%v, want ErrMissingChecksum", err)
	}

	// Auxiliary blockmap without checksum -> excluded and succeeds.
	multilineNotes := "## Release 1.0.0\n- Fixed 'single quotes'\n- Added \"double quotes\"\n- Line three"
	relWithAux := releases.Release{
		Version: "1.0.0", Channel: releases.ChannelStable, PublishedAt: pub, IsEnabled: true,
		Notes: multilineNotes,
		Assets: []releases.Asset{
			{Name: "App-1.0.0-mac.zip", Platform: releases.PlatformDarwin, Size: 100, SHA512: shaX64},
			{Name: "App-1.0.0-mac.zip.blockmap", Platform: releases.PlatformDarwin, Size: 10},
			{Name: "latest-mac.yml", Platform: releases.PlatformDarwin, Size: 5},
		},
	}
	macYml, err := releases.GenerateLatestMacYml(relWithAux, relWithAux.Assets)
	if err != nil {
		t.Fatalf("auxiliary file without checksum should succeed: %v", err)
	}
	var parsedMac struct {
		ReleaseNotes string `yaml:"releaseNotes"`
		Files        []struct {
			URL string `yaml:"url"`
		} `yaml:"files"`
	}
	if err := yaml.Unmarshal([]byte(macYml), &parsedMac); err != nil {
		t.Fatalf("yaml.Unmarshal macYml: %v\n%s", err, macYml)
	}
	if len(parsedMac.Files) != 1 || parsedMac.Files[0].URL != "App-1.0.0-mac.zip" {
		t.Fatalf("auxiliary files must be excluded from files list, got %+v", parsedMac.Files)
	}
	if parsedMac.ReleaseNotes != multilineNotes {
		t.Fatalf("multiline releaseNotes round-trip mismatch:\ngot:  %q\nwant: %q", parsedMac.ReleaseNotes, multilineNotes)
	}
}

func TestParseElectronBuilderYmlSHA512YAMLVariants(t *testing.T) {
	t.Parallel()

	sha1 := makeValidSHA512(10)
	sha2 := makeValidSHA512(20)
	sha3 := makeValidSHA512(30)
	shaTop := makeValidSHA512(40)

	rawYml := fmt.Sprintf(`version: 2.0.0
files:
  - sha512: %s
    url: "App \"Quoted\" 2.0.0.zip"
    size: 1234
  - { sha512: '%s', url: 'App''s Installer.dmg', size: 5678 }
  - url: App-2.0.0.AppImage
    sha512: %s
path: "App \"Quoted\" 2.0.0.zip"
sha512: %s
`, sha1, sha2, sha3, shaTop)

	got := releases.ParseElectronBuilderYmlSHA512(rawYml)
	if got[`App "Quoted" 2.0.0.zip`] != sha1 {
		t.Fatalf("reversed key order + escaped quotes failed: got %q, want %q (per-file must win over top-level)", got[`App "Quoted" 2.0.0.zip`], sha1)
	}
	if got[`App's Installer.dmg`] != sha2 {
		t.Fatalf("flow-style + single-quoted escape failed: got %q, want %q", got[`App's Installer.dmg`], sha2)
	}
	if got["App-2.0.0.AppImage"] != sha3 {
		t.Fatalf("standard entry failed: got %q, want %q", got["App-2.0.0.AppImage"], sha3)
	}
}

func TestSquirrelWindowsRejected(t *testing.T) {
	t.Parallel()

	rels := []releases.Release{{
		Version: "2.0.0", Channel: releases.ChannelStable, PublishedAt: time.Now().UTC(), IsEnabled: true,
		Assets: []releases.Asset{
			{Name: "App-Setup-2.0.0.exe", Platform: releases.PlatformWindows, Arch: "x64", DownloadURL: "https://cdn.example.com/win.exe"},
		},
	}}
	_, _, err := releases.ResolveSquirrelUpdate(rels, "1.0.0", releases.ReleaseRequest{
		Platform: releases.PlatformWindows,
		Arch:     "x64",
		Channel:  releases.ChannelStable,
	}, nil)
	if !errors.Is(err, releases.ErrUnsupportedSquirrelPlatform) {
		t.Fatalf("expected ErrUnsupportedSquirrelPlatform for Windows, got %v", err)
	}
}

func TestDownloadSelectionSkipsNonInstallersAndHonorsExactChannel(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	sha := makeValidSHA512(7)

	// Newest release only has a Windows .blockmap; older release has real .exe installer.
	rels := []releases.Release{
		{
			Version: "2.0.0", Channel: releases.ChannelStable, PublishedAt: now, IsEnabled: true,
			Assets: []releases.Asset{
				{Name: "App-Setup-2.0.0.exe.blockmap", Platform: releases.PlatformWindows, Arch: "x64"},
				{Name: "App-2.0.0-arm64.dmg.blockmap", Platform: releases.PlatformDarwin, Arch: "arm64"},
				{Name: "App-2.0.0-universal.dmg", Platform: releases.PlatformDarwin, Arch: "universal"},
			},
		},
		{
			Version: "1.9.0", Channel: releases.ChannelStable, PublishedAt: now.Add(-time.Hour), IsEnabled: true,
			Assets: []releases.Asset{
				{Name: "App-Setup-1.9.0.msi", Platform: releases.PlatformWindows, Arch: "x64"},
				{Name: "App-1.9.0.rpm", Platform: releases.PlatformLinux, Arch: "x64"},
			},
		},
	}

	winSel := releases.SelectCompatibleRelease(rels, releases.ReleaseRequest{
		AppType:  releases.AppTypeElectron,
		Channel:  releases.ChannelStable,
		Platform: releases.PlatformWindows,
		Arch:     "x64",
		Purpose:  "download",
	})
	if winSel == nil || winSel.Release.Version != "1.9.0" || winSel.Asset.Name != "App-Setup-1.9.0.msi" {
		t.Fatalf("expected fallback to older 1.9.0 .msi installer, got %+v", winSel)
	}

	// Arm64 blockmap must not shadow universal dmg.
	macSel := releases.SelectCompatibleRelease(rels, releases.ReleaseRequest{
		AppType:  releases.AppTypeSparkle,
		Channel:  releases.ChannelStable,
		Platform: releases.PlatformDarwin,
		Arch:     "arm64",
		Purpose:  "download",
	})
	if macSel == nil || macSel.Asset.Name != "App-2.0.0-universal.dmg" {
		t.Fatalf("expected universal.dmg over arm64 blockmap, got %+v", macSel)
	}

	// Linux .rpm supported.
	linuxSel := releases.SelectCompatibleRelease(rels, releases.ReleaseRequest{
		AppType:  releases.AppTypeElectron,
		Channel:  releases.ChannelStable,
		Platform: releases.PlatformLinux,
		Arch:     "x64",
		Purpose:  "download",
	})
	if linuxSel == nil || linuxSel.Asset.Name != "App-1.9.0.rpm" {
		t.Fatalf("expected .rpm fallback, got %+v", linuxSel)
	}

	// ExactChannel: BETA only when only STABLE exists -> nil / error.
	onlyStable := []releases.Release{{
		Version: "2.0.0", Channel: releases.ChannelStable, PublishedAt: now, IsEnabled: true,
		Assets: []releases.Asset{{Name: "App-2.0.0-mac.zip", Platform: releases.PlatformDarwin, Arch: "arm64", SHA512: sha}},
	}}
	if opts := releases.GetPlatformDownloadOptions(onlyStable, releases.AppTypeElectron, releases.ChannelBeta, releases.ChannelOptions{
		EnableBeta:   true,
		ExactChannel: true,
	}); len(opts) != 0 {
		t.Fatalf("ExactChannel BETA with only STABLE must return empty, got %+v", opts)
	}
	if _, _, err := releases.GenerateLatestYmlForFilename("beta-mac.yml", onlyStable, releases.ChannelOptions{
		EnableBeta:   true,
		ExactChannel: true,
	}, ""); !errors.Is(err, releases.ErrNoPlatformAssets) {
		t.Fatalf("ExactChannel beta-mac.yml with only STABLE: got err=%v, want ErrNoPlatformAssets", err)
	}

	// ExactChannel: newer STABLE competes with older BETA -> selects BETA.
	mixed := []releases.Release{
		{
			Version: "3.0.0", Channel: releases.ChannelStable, PublishedAt: now, IsEnabled: true,
			Assets: []releases.Asset{{Name: "App-3.0.0-mac.zip", Platform: releases.PlatformDarwin, Arch: "arm64", SHA512: sha}},
		},
		{
			Version: "2.5.0-beta.1", Channel: releases.ChannelBeta, PublishedAt: now.Add(-time.Hour), IsEnabled: true,
			Assets: []releases.Asset{{Name: "App-2.5.0-beta.1-mac.zip", Platform: releases.PlatformDarwin, Arch: "arm64", SHA512: sha}},
		},
	}
	exactOpts := releases.GetPlatformDownloadOptions(mixed, releases.AppTypeElectron, releases.ChannelBeta, releases.ChannelOptions{
		EnableBeta:   true,
		ExactChannel: true,
	})
	if len(exactOpts) != 1 || exactOpts[0].Release.Version != "2.5.0-beta.1" {
		t.Fatalf("ExactChannel BETA should pick 2.5.0-beta.1 over newer STABLE, got %+v", exactOpts)
	}
	_, relBeta, err := releases.GenerateLatestYmlForFilename("beta-mac.yml", mixed, releases.ChannelOptions{
		EnableBeta:   true,
		ExactChannel: true,
	}, "")
	if err != nil || relBeta == nil || relBeta.Version != "2.5.0-beta.1" {
		t.Fatalf("ExactChannel beta-mac.yml got rel=%+v err=%v, want 2.5.0-beta.1", relBeta, err)
	}
}

func TestStrictSemverParsingAndPrereleaseOrdering(t *testing.T) {
	t.Parallel()

	invalid := []string{
		"01.2.3",
		"1.02.3",
		"1.2.03",
		"1.2.3-beta.01",
		"1.2.3-00",
		"1.2.3+build..1",
		"1.2.3+.1",
		"1.2.3+1.",
		"1.2.3+",
	}
	for _, s := range invalid {
		if sv, ok := releases.ParseSemver(s); ok {
			t.Errorf("ParseSemver(%q) succeeded (%+v), want false", s, sv)
		}
	}

	valid := []string{
		"0.0.0",
		"1.2.3+build.001",
		"1.2.3-0.alpha.0+001.20130313144700",
		"1.0.0--1",
	}
	for _, s := range valid {
		if _, ok := releases.ParseSemver(s); !ok {
			t.Errorf("ParseSemver(%q) failed, want true", s)
		}
	}

	// Signed-looking prerelease "-1" is alphanumeric, so higher precedence than numeric "999".
	a, _ := releases.ParseSemver("1.0.0--1")
	b, _ := releases.ParseSemver("1.0.0-999")
	if got := releases.CompareSemver(a, b); got != 1 {
		t.Fatalf("CompareSemver(1.0.0--1, 1.0.0-999) = %d, want 1", got)
	}
	if got := releases.CompareSemver(b, a); got != -1 {
		t.Fatalf("CompareSemver(1.0.0-999, 1.0.0--1) = %d, want -1", got)
	}

	// Arbitrarily large numeric prerelease identifiers exceeding int64.
	bigA, _ := releases.ParseSemver("1.0.0-999999999999999999999999999999")
	bigB, _ := releases.ParseSemver("1.0.0-1000000000000000000000000000000")
	if got := releases.CompareSemver(bigA, bigB); got != -1 {
		t.Fatalf("big numeric comparison = %d, want -1", got)
	}
	if got := releases.CompareSemver(bigB, bigA); got != 1 {
		t.Fatalf("big numeric reverse comparison = %d, want 1", got)
	}

	// Antisymmetry even for manually constructed structs with equal numeric value ("01" vs "1").
	m1 := &releases.Semver{Major: 1, Prerelease: []string{"01"}}
	m2 := &releases.Semver{Major: 1, Prerelease: []string{"1"}}
	if got := releases.CompareSemver(m1, m2); got != 0 {
		t.Fatalf("CompareSemver(01, 1) = %d, want 0", got)
	}
	if releases.CompareSemver(m1, m2) != -releases.CompareSemver(m2, m1) {
		t.Fatal("CompareSemver violated antisymmetry")
	}
}

func TestGetReleaseChannelIgnoresBuildMetadata(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"1.2.3+src.123":         releases.ChannelStable,
		"1.2.3+beta.build":      releases.ChannelStable,
		"1.2.3+alpha.1":         releases.ChannelStable,
		"1.2.3+dev.1":           releases.ChannelStable,
		"1.2.3-rc.2+build.1":    releases.ChannelBeta,
		"1.2.3-beta.1+src.123":  releases.ChannelBeta,
		"1.2.3-alpha.1+src.123": releases.ChannelAlpha,
		"1.2.3-dev.5+src.123":   releases.ChannelDev,
		"v1.0+src.123":          releases.ChannelStable,
		"v1.0-beta+src.123":     releases.ChannelBeta,
	}
	for tag, want := range cases {
		if got := releases.GetReleaseChannel(tag); got != want {
			t.Errorf("GetReleaseChannel(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestSparkleNumericBuildCheckedUTF8TruncationAndNotes(t *testing.T) {
	t.Parallel()

	v99, err := releases.ComputeSparkleVersionChecked("1.0.99", releases.SparkleStrategyNumericBuild)
	if err != nil || v99 != "10099" {
		t.Fatalf("1.0.99 -> (%q, %v), want (10099, nil)", v99, err)
	}
	v110, err := releases.ComputeSparkleVersionChecked("1.1.0", releases.SparkleStrategyNumericBuild)
	if err != nil || v110 != "10100" {
		t.Fatalf("1.1.0 -> (%q, %v), want (10100, nil)", v110, err)
	}
	for _, bad := range []string{"1.0.100", "1.0.101", "1.100.0", "99999999999999999999.0.0"} {
		if got, err := releases.ComputeSparkleVersionChecked(bad, releases.SparkleStrategyNumericBuild); !errors.Is(err, releases.ErrInvalidSparkleVersion) {
			t.Errorf("ComputeSparkleVersionChecked(%q) = (%q, %v), want ErrInvalidSparkleVersion", bad, got, err)
		}
	}

	// Multibyte UTF-8 truncation must yield valid UTF-8 and valid XML.
	longUTF8 := strings.Repeat("界", 1700)
	xmlOut := releases.GenerateAppcastXML([]releases.Release{{
		Version:     "1.0.0",
		Channel:     releases.ChannelStable,
		Notes:       longUTF8,
		PublishedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		IsEnabled:   true,
		Assets: []releases.Asset{{
			Name: "App-1.0.0-mac.zip", Platform: releases.PlatformDarwin, Size: 100, DownloadURL: "https://cdn.example.com/a.zip",
		}},
	}}, releases.SparkleAppcastOptions{Title: "UTF8App", Link: "https://example.com"})
	if !utf8.ValidString(xmlOut) {
		t.Fatal("generated appcast XML contains invalid UTF-8 after truncation")
	}
	var doc any
	if err := xml.Unmarshal([]byte(xmlOut), &doc); err != nil {
		t.Fatalf("generated appcast XML failed xml.Unmarshal: %v", err)
	}

	// Changelog pointer followed by substantive notes must NOT be suppressed.
	withSubstantive := "**Full Changelog**: https://github.com/a/b/compare/v1...v2\n\n### Fixes\n- Fixed crash on launch"
	if got := releases.GetRenderableReleaseNotes(withSubstantive); got != withSubstantive {
		t.Fatalf("substantive notes after changelog link were suppressed: got %q", got)
	}
}

func TestServeBytesHEADIfRangeAndErrorCacheControl(t *testing.T) {
	t.Parallel()

	payload := []byte("0123456789abcdef")
	modTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// 1. HEAD with Range MUST return 200 with full Content-Length (not 206).
	recHead := httptest.NewRecorder()
	reqHead := httptest.NewRequest(http.MethodHead, "/app.zip", nil)
	reqHead.Header.Set("Range", "bytes=0-3")
	releases.ServeBytes(recHead, reqHead, payload, releases.StreamOptions{ETag: `"v1"`})
	if recHead.Code != http.StatusOK || recHead.Header().Get("Content-Length") != "16" || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD+Range got code=%d cl=%q bodyLen=%d, want 200 cl=16 bodyLen=0", recHead.Code, recHead.Header().Get("Content-Length"), recHead.Body.Len())
	}

	// 2. GET with matching strong If-Range ETag -> 206.
	recMatch := httptest.NewRecorder()
	reqMatch := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqMatch.Header.Set("Range", "bytes=0-3")
	reqMatch.Header.Set("If-Range", `"v1"`)
	releases.ServeBytes(recMatch, reqMatch, payload, releases.StreamOptions{ETag: `"v1"`})
	if recMatch.Code != http.StatusPartialContent || recMatch.Body.String() != "0123" {
		t.Fatalf("matching If-Range ETag: code=%d body=%q", recMatch.Code, recMatch.Body.String())
	}

	// 3. GET with mismatching If-Range ETag -> full 200.
	recMismatch := httptest.NewRecorder()
	reqMismatch := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqMismatch.Header.Set("Range", "bytes=0-3")
	reqMismatch.Header.Set("If-Range", `"v0"`)
	releases.ServeBytes(recMismatch, reqMismatch, payload, releases.StreamOptions{ETag: `"v1"`})
	if recMismatch.Code != http.StatusOK || recMismatch.Body.String() != string(payload) {
		t.Fatalf("mismatching If-Range ETag: code=%d body=%q", recMismatch.Code, recMismatch.Body.String())
	}

	// 4. GET with weak If-Range ETag -> full 200.
	recWeak := httptest.NewRecorder()
	reqWeak := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqWeak.Header.Set("Range", "bytes=0-3")
	reqWeak.Header.Set("If-Range", `W/"v1"`)
	releases.ServeBytes(recWeak, reqWeak, payload, releases.StreamOptions{ETag: `"v1"`})
	if recWeak.Code != http.StatusOK || recWeak.Body.String() != string(payload) {
		t.Fatalf("weak If-Range ETag must return full 200: code=%d", recWeak.Code)
	}

	// 5. GET with matching and mismatching If-Range Last-Modified.
	recDateMatch := httptest.NewRecorder()
	reqDateMatch := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqDateMatch.Header.Set("Range", "bytes=0-3")
	reqDateMatch.Header.Set("If-Range", modTime.Format(http.TimeFormat))
	releases.ServeBytes(recDateMatch, reqDateMatch, payload, releases.StreamOptions{LastModified: modTime})
	if recDateMatch.Code != http.StatusPartialContent || recDateMatch.Body.String() != "0123" {
		t.Fatalf("matching If-Range date: code=%d body=%q", recDateMatch.Code, recDateMatch.Body.String())
	}

	recDateOld := httptest.NewRecorder()
	reqDateOld := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqDateOld.Header.Set("Range", "bytes=0-3")
	reqDateOld.Header.Set("If-Range", modTime.Add(-time.Minute).Format(http.TimeFormat))
	releases.ServeBytes(recDateOld, reqDateOld, payload, releases.StreamOptions{LastModified: modTime})
	if recDateOld.Code != http.StatusOK || recDateOld.Body.String() != string(payload) {
		t.Fatalf("mismatching If-Range date: code=%d", recDateOld.Code)
	}

	// 6. GET with If-Range when no validator is available -> full 200.
	recNoVal := httptest.NewRecorder()
	reqNoVal := httptest.NewRequest(http.MethodGet, "/app.zip", nil)
	reqNoVal.Header.Set("Range", "bytes=0-3")
	reqNoVal.Header.Set("If-Range", `"v1"`)
	releases.ServeBytes(recNoVal, reqNoVal, payload, releases.StreamOptions{})
	if recNoVal.Code != http.StatusOK || recNoVal.Body.String() != string(payload) {
		t.Fatalf("unavailable validator with If-Range must return full 200: code=%d", recNoVal.Code)
	}

	// 7. ApplyProxyDownloadHeaders cache policy across 200, 206, 404, 416, 503.
	for _, tc := range []struct {
		status int
		wantCC string
	}{
		{http.StatusOK, releases.DefaultImmutableCacheControl},
		{http.StatusPartialContent, releases.DefaultImmutableCacheControl},
		{http.StatusNotFound, "no-store"},
		{http.StatusRequestedRangeNotSatisfiable, "no-store"},
		{http.StatusServiceUnavailable, "no-store"},
	} {
		dst := http.Header{}
		releases.ApplyProxyDownloadHeaders(dst, tc.status, http.Header{}, releases.StreamOptions{})
		if got := dst.Get("Cache-Control"); got != tc.wantCC {
			t.Errorf("status %d Cache-Control = %q, want %q", tc.status, got, tc.wantCC)
		}
	}
}

func BenchmarkGetPlatformDownloadOptions(b *testing.B) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rels := make([]releases.Release, 0, 200)
	for i := 0; i < 200; i++ {
		rels = append(rels, releases.Release{
			Version:     fmt.Sprintf("1.%d.%d", i/10, i%10),
			Channel:     releases.ChannelStable,
			PublishedAt: now.Add(time.Duration(i) * time.Hour),
			IsEnabled:   true,
			Assets: []releases.Asset{
				{Name: "App-mac-arm64.dmg", Platform: releases.PlatformDarwin, Arch: "arm64"},
				{Name: "App-mac-x64.dmg", Platform: releases.PlatformDarwin, Arch: "x64"},
				{Name: "App-win.exe", Platform: releases.PlatformWindows, Arch: "x64"},
				{Name: "App-linux-x64.AppImage", Platform: releases.PlatformLinux, Arch: "x64"},
				{Name: "App-linux-arm64.AppImage", Platform: releases.PlatformLinux, Arch: "arm64"},
			},
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		opts := releases.GetPlatformDownloadOptions(rels, releases.AppTypeElectron, releases.ChannelStable, releases.ChannelOptions{})
		if len(opts) != 5 {
			b.Fatalf("expected 5 options, got %d", len(opts))
		}
	}
}
