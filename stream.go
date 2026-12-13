package releases

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.laravel.com/web"
)

const (
	// DefaultImmutableCacheControl disables proxy transformations while caching release binaries.
	DefaultImmutableCacheControl = "public, max-age=31536000, no-transform"
	// DefaultFeedCacheControl caches update feed XML/YAML briefly.
	DefaultFeedCacheControl = "public, max-age=60"

	defaultStreamHeaderTimeout = 30 * time.Second
)

var (
	defaultStreamTransportOnce sync.Once
	defaultStreamTransport     *http.Transport
)

func sharedDefaultStreamTransport() *http.Transport {
	defaultStreamTransportOnce.Do(func() {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = defaultStreamHeaderTimeout
		defaultStreamTransport = tr
	})
	return defaultStreamTransport
}

// StreamOptions configures framing-safe binary download headers.
type StreamOptions struct {
	ContentType       string
	FallbackSize      int64 // > 0 emits Content-Length fallback when upstream omits it; set FallbackSizeKnown for explicit 0
	FallbackSizeKnown bool
	Filename          string
	CacheControl      string
	Inline            bool
	ETag              string    // Optional strong ETag (e.g. `"v1"`) used for If-Range validation in ServeBytes
	LastModified      time.Time // Optional modification time used for If-Range validation in ServeBytes
}

var contentRangeBytesRe = regexp.MustCompile(`(?i)^bytes\s+(\d+)-(\d+)/(\d+|\*)$`)

// ParseContentRangeLength extracts the exact byte length (end - start + 1) from
// a valid HTTP `Content-Range: bytes start-end/total` header.
func ParseContentRangeLength(contentRange string) (int64, bool) {
	m := contentRangeBytesRe.FindStringSubmatch(strings.TrimSpace(contentRange))
	if len(m) != 4 {
		return 0, false
	}
	start, err1 := strconv.ParseInt(m[1], 10, 64)
	end, err2 := strconv.ParseInt(m[2], 10, 64)
	if err1 != nil || err2 != nil || end < start {
		return 0, false
	}
	if m[3] != "*" {
		total, err3 := strconv.ParseInt(m[3], 10, 64)
		if err3 != nil || end >= total {
			return 0, false
		}
	}
	return end - start + 1, true
}

// ParseSingleByteRange parses a single-range `Range: bytes=...` header against totalSize.
// Supports `bytes=start-end`, `bytes=start-`, and suffix `bytes=-length`.
// Multi-range requests return ok=false so callers can fall back to full content or 416.
func ParseSingleByteRange(rangeHeader string, totalSize int64) (start, end int64, ok bool) {
	h := strings.TrimSpace(rangeHeader)
	if totalSize <= 0 || !strings.HasPrefix(strings.ToLower(h), "bytes=") {
		return 0, 0, false
	}
	spec := strings.TrimSpace(h[len("bytes="):])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false
	}
	parts := strings.SplitN(spec, "-", 2)
	if len(parts) != 2 {
		return 0, 0, false
	}
	startStr := strings.TrimSpace(parts[0])
	endStr := strings.TrimSpace(parts[1])

	if startStr == "" {
		// Suffix byte range: bytes=-N
		suffixLen, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || suffixLen <= 0 {
			return 0, 0, false
		}
		if suffixLen >= totalSize {
			return 0, totalSize - 1, true
		}
		return totalSize - suffixLen, totalSize - 1, true
	}

	s, err := strconv.ParseInt(startStr, 10, 64)
	if err != nil || s < 0 || s >= totalSize {
		return 0, 0, false
	}
	e := totalSize - 1
	if endStr != "" {
		parsedEnd, err := strconv.ParseInt(endStr, 10, 64)
		if err != nil || parsedEnd < s {
			return 0, 0, false
		}
		if parsedEnd < e {
			e = parsedEnd
		}
	}
	return s, e, true
}

func isUpstreamCompressed(h http.Header) bool {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	return enc != "" && enc != "identity"
}

// ApplyProxyDownloadHeaders sets framing-safe Content-Length, Content-Range,
// Content-Encoding, Accept-Ranges, Cache-Control, Content-Type, and Content-Disposition
// headers for proxied binary downloads.
//
// In particular, Content-Length is never emitted when the upstream response was
// compressed (preventing framing mismatches) while preserving the upstream
// Content-Encoding so compressed bytes are never mislabeled as identity. On 206
// Partial Content responses it falls back to deriving the exact length from
// Content-Range when upstream omits Content-Length. Non-200/206 responses
// default to Cache-Control: no-store.
func ApplyProxyDownloadHeaders(dst http.Header, status int, src http.Header, opts StreamOptions) {
	cacheControl := opts.CacheControl
	if cacheControl == "" {
		if status == http.StatusOK || status == http.StatusPartialContent {
			cacheControl = DefaultImmutableCacheControl
		} else {
			cacheControl = "no-store"
		}
	}
	ct := ""
	if src != nil {
		ct = src.Get("Content-Type")
	}
	if ct == "" {
		ct = opts.ContentType
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	dst.Set("Content-Type", ct)

	compressed := src != nil && isUpstreamCompressed(src)
	if !compressed {
		upLen := ""
		if src != nil {
			upLen = strings.TrimSpace(src.Get("Content-Length"))
			if n, err := strconv.ParseInt(upLen, 10, 64); err != nil || n < 0 {
				upLen = ""
			}
		}
		if status == http.StatusPartialContent {
			if upLen != "" {
				dst.Set("Content-Length", upLen)
			} else if src != nil {
				if crLen, ok := ParseContentRangeLength(src.Get("Content-Range")); ok {
					dst.Set("Content-Length", strconv.FormatInt(crLen, 10))
				}
			}
		} else if status == http.StatusOK {
			if upLen != "" {
				dst.Set("Content-Length", upLen)
			} else if opts.FallbackSize > 0 || (opts.FallbackSizeKnown && opts.FallbackSize >= 0) {
				dst.Set("Content-Length", strconv.FormatInt(opts.FallbackSize, 10))
			}
		}
	}

	ar := ""
	if src != nil {
		ar = src.Get("Accept-Ranges")
	}
	if ar == "" {
		ar = "bytes"
	}
	dst.Set("Accept-Ranges", ar)
	dst.Set("Cache-Control", cacheControl)
	if compressed {
		dst.Set("Content-Encoding", strings.TrimSpace(src.Get("Content-Encoding")))
	} else {
		dst.Set("Content-Encoding", "identity")
	}

	if src != nil {
		if cr := src.Get("Content-Range"); cr != "" {
			dst.Set("Content-Range", cr)
		}
		if cd := src.Get("Content-Disposition"); cd != "" {
			dst.Set("Content-Disposition", cd)
			return
		}
	}
	if opts.Filename != "" {
		disp := "attachment"
		if opts.Inline {
			disp = "inline"
		}
		safeName := strings.ReplaceAll(opts.Filename, `"`, `\"`)
		dst.Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disp, safeName))
	}
}

func ifRangeMatches(ifRange, etag, lastModHeader string, lastMod time.Time) bool {
	ifRange = strings.TrimSpace(ifRange)
	if ifRange == "" {
		return true
	}
	// RFC 9110 §13.1.5: weak validators never match If-Range.
	if strings.HasPrefix(ifRange, "W/") || strings.HasPrefix(ifRange, "w/") {
		return false
	}
	if strings.HasPrefix(ifRange, `"`) {
		etag = strings.TrimSpace(etag)
		return etag != "" && strings.HasPrefix(etag, `"`) && etag == ifRange
	}
	wantMod, err := http.ParseTime(ifRange)
	if err != nil {
		return false
	}
	repMod := lastMod
	if repMod.IsZero() && strings.TrimSpace(lastModHeader) != "" {
		if parsed, err := http.ParseTime(strings.TrimSpace(lastModHeader)); err == nil {
			repMod = parsed
		}
	}
	if repMod.IsZero() {
		return false
	}
	return wantMod.UTC().Truncate(time.Second).Equal(repMod.UTC().Truncate(time.Second))
}

// ServeBytes serves an in-memory binary payload with framing-safe headers,
// HEAD support, If-Range validation, and GET single byte-range 206 Partial
// Content / 416 handling.
func ServeBytes(w http.ResponseWriter, r *http.Request, data []byte, opts StreamOptions) {
	ct := opts.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	cc := opts.CacheControl
	if cc == "" {
		cc = DefaultImmutableCacheControl
	}
	w.Header().Set("Content-Type", ct)
	if opts.Filename != "" {
		disp := "attachment"
		if opts.Inline {
			disp = "inline"
		}
		safeName := strings.ReplaceAll(opts.Filename, `"`, `\"`)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disp, safeName))
	}
	if opts.ETag != "" {
		w.Header().Set("ETag", opts.ETag)
	}
	if !opts.LastModified.IsZero() {
		w.Header().Set("Last-Modified", opts.LastModified.UTC().Format(http.TimeFormat))
	}
	w.Header().Set("Cache-Control", cc)
	w.Header().Set("Content-Encoding", "identity")
	w.Header().Set("Accept-Ranges", "bytes")

	rangeHdr := strings.TrimSpace(r.Header.Get("Range"))
	if r.Method == http.MethodGet &&
		rangeHdr != "" &&
		strings.HasPrefix(strings.ToLower(rangeHdr), "bytes=") &&
		!strings.Contains(rangeHdr, ",") &&
		ifRangeMatches(r.Header.Get("If-Range"), w.Header().Get("ETag"), w.Header().Get("Last-Modified"), opts.LastModified) {
		start, end, ok := ParseSingleByteRange(rangeHdr, int64(len(data)))
		if !ok {
			if opts.CacheControl == "" {
				w.Header().Set("Cache-Control", "no-store")
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(data)))
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		slice := data[start : end+1]
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// ProxyUpstreamResponse writes framing-safe headers from an upstream binary
// response and copies resp.Body (unless r.Method == HEAD).
func ProxyUpstreamResponse(w http.ResponseWriter, r *http.Request, resp *http.Response, opts StreamOptions) error {
	if resp == nil {
		return fmt.Errorf("releases: nil upstream response")
	}
	ApplyProxyDownloadHeaders(w.Header(), resp.StatusCode, resp.Header, opts)
	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead || resp.Body == nil {
		return nil
	}
	_, err := io.Copy(w, resp.Body)
	return err
}

// GitHubStreamOptions configures FetchGitHubAssetStream.
type GitHubStreamOptions struct {
	UserAgent     string
	HeaderTimeout time.Duration
	Transport     http.RoundTripper
}

type onCloseReadCloser struct {
	io.ReadCloser
	once    sync.Once
	onClose func()
}

func (c *onCloseReadCloser) Close() error {
	var err error
	if c.ReadCloser != nil {
		err = c.ReadCloser.Close()
	}
	c.once.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

func wrapResponseBodyCleanup(resp *http.Response, fn func()) {
	if resp == nil || fn == nil {
		return
	}
	resp.Body = &onCloseReadCloser{
		ReadCloser: resp.Body,
		onClose:    fn,
	}
}

func prepareHeaderTimeoutTransport(base http.RoundTripper, headerTimeout time.Duration) (rt http.RoundTripper, cleanup func(), usesTransportTimeout bool) {
	if base == nil {
		if headerTimeout == defaultStreamHeaderTimeout {
			return sharedDefaultStreamTransport(), nil, true
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = headerTimeout
		return tr, tr.CloseIdleConnections, true
	}
	if tr, ok := base.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.ResponseHeaderTimeout = headerTimeout
		return cloned, cloned.CloseIdleConnections, true
	}
	return base, nil, false
}

func doWithHeaderTimeout(ctx context.Context, client *http.Client, req *http.Request, timeout time.Duration, usesTransportTimeout bool) (*http.Response, error) {
	if usesTransportTimeout || timeout <= 0 {
		return client.Do(req)
	}
	reqCtx, cancel := context.WithCancel(ctx)
	req = req.WithContext(reqCtx)
	type result struct {
		resp *http.Response
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		resp, err := client.Do(req)
		ch <- result{resp: resp, err: err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		if res.err != nil {
			cancel()
			return nil, res.err
		}
		wrapResponseBodyCleanup(res.resp, cancel)
		return res.resp, nil
	case <-timer.C:
		cancel()
		go func() {
			if res := <-ch; res.resp != nil && res.resp.Body != nil {
				_ = res.resp.Body.Close()
			}
		}()
		return nil, fmt.Errorf("releases: timeout awaiting response headers: %w", context.DeadlineExceeded)
	case <-ctx.Done():
		cancel()
		go func() {
			if res := <-ch; res.resp != nil && res.resp.Body != nil {
				_ = res.resp.Body.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// FetchGitHubAssetStream opens an asset download stream from GitHub's API or
// browser download URL. When GitHub redirects (302/307) to a pre-signed CDN URL,
// it follows the redirect WITHOUT forwarding the GitHub Authorization header,
// forces `Accept-Encoding: identity`, preserves Range headers, enforces
// HeaderTimeout only while waiting for response headers (never cutting off long
// body streams), and falls back from HEAD to GET if the CDN replies 405 Method
// Not Allowed.
func FetchGitHubAssetStream(
	ctx context.Context,
	assetURL, accessToken, authScheme, rangeHdr, method string,
	opts *GitHubStreamOptions,
) (*http.Response, error) {
	ua := "laravel-go-releases"
	headerTimeout := defaultStreamHeaderTimeout
	var baseTransport http.RoundTripper
	if opts != nil {
		if opts.UserAgent != "" {
			ua = opts.UserAgent
		}
		if opts.HeaderTimeout > 0 {
			headerTimeout = opts.HeaderTimeout
		}
		baseTransport = opts.Transport
	}

	rt, transportCleanup, usesTransportTimeout := prepareHeaderTimeoutTransport(baseTransport, headerTimeout)
	cleanupOnErr := func() {
		if transportCleanup != nil {
			transportCleanup()
		}
	}

	noRedirClient := &http.Client{
		Timeout:   0,
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, assetURL, nil)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("Accept-Encoding", "identity")
	if accessToken != "" {
		if authScheme == "" {
			authScheme = "Bearer"
		}
		req.Header.Set("Authorization", authScheme+" "+accessToken)
	}
	if rangeHdr != "" {
		req.Header.Set("Range", rangeHdr)
	}

	resp, err := doWithHeaderTimeout(ctx, noRedirClient, req, headerTimeout, usesTransportTimeout)
	if err != nil {
		cleanupOnErr()
		return nil, err
	}
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect {
		loc := resp.Header.Get("Location")
		if loc != "" {
			_ = resp.Body.Close()
			cdnClient := &http.Client{Timeout: 0, Transport: rt}
			cdnMethod := http.MethodGet
			if method == http.MethodHead {
				cdnMethod = http.MethodHead
			}
			cdnReq, err := http.NewRequestWithContext(ctx, cdnMethod, loc, nil)
			if err != nil {
				cleanupOnErr()
				return nil, err
			}
			cdnReq.Header.Set("Accept-Encoding", "identity")
			if rangeHdr != "" {
				cdnReq.Header.Set("Range", rangeHdr)
			}
			cdnResp, err := doWithHeaderTimeout(ctx, cdnClient, cdnReq, headerTimeout, usesTransportTimeout)
			if err != nil {
				cleanupOnErr()
				return nil, err
			}
			if cdnMethod == http.MethodHead && cdnResp.StatusCode == http.StatusMethodNotAllowed {
				_ = cdnResp.Body.Close()
				getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
				if err != nil {
					cleanupOnErr()
					return nil, err
				}
				getReq.Header.Set("Accept-Encoding", "identity")
				if rangeHdr != "" {
					getReq.Header.Set("Range", rangeHdr)
				}
				getResp, err := doWithHeaderTimeout(ctx, cdnClient, getReq, headerTimeout, usesTransportTimeout)
				if err != nil {
					cleanupOnErr()
					return nil, err
				}
				wrapResponseBodyCleanup(getResp, transportCleanup)
				return getResp, nil
			}
			wrapResponseBodyCleanup(cdnResp, transportCleanup)
			return cdnResp, nil
		}
	}
	wrapResponseBodyCleanup(resp, transportCleanup)
	return resp, nil
}

// --- Laravel for Go (go.laravel.com/web) Response & Handler Helpers ---

// AppcastResponse returns a Laravel *web.Response carrying Sparkle appcast XML
// with identity encoding and cache headers.
func AppcastResponse(xmlBody string, maxAge time.Duration) *web.Response {
	cc := DefaultFeedCacheControl
	if maxAge > 0 {
		cc = fmt.Sprintf("public, max-age=%d", int(maxAge.Seconds()))
	}
	return web.Text(xmlBody).
		WithHeader("Content-Type", "application/xml; charset=utf-8").
		WithHeader("Cache-Control", cc).
		WithHeader("Content-Encoding", "identity").
		WithHeader("Content-Length", strconv.Itoa(len(xmlBody)))
}

// YAMLFeedResponse returns a Laravel *web.Response carrying electron-builder YAML
// (`latest.yml`, `latest-mac.yml`, `latest-linux.yml`).
func YAMLFeedResponse(ymlBody string, maxAge time.Duration) *web.Response {
	cc := DefaultFeedCacheControl
	if maxAge > 0 {
		cc = fmt.Sprintf("public, max-age=%d", int(maxAge.Seconds()))
	}
	return web.Text(ymlBody).
		WithHeader("Content-Type", "text/yaml; charset=utf-8").
		WithHeader("Cache-Control", cc).
		WithHeader("Content-Encoding", "identity").
		WithHeader("Content-Length", strconv.Itoa(len(ymlBody)))
}

// SquirrelResponse returns 200 JSON when update is non-nil, or 204 No Content when up-to-date.
func SquirrelResponse(update *ElectronUpdateResponse) *web.Response {
	if update == nil {
		return web.NoContent()
	}
	return web.JSON(update).WithHeader("Cache-Control", "no-store")
}

// StreamBytesHandler adapts a binary loader into a framing-safe Laravel web.Handler
// supporting GET, HEAD, and single byte-range 206 Partial Content responses.
func StreamBytesHandler(load func(r *http.Request) (data []byte, opts StreamOptions, err error)) web.Handler {
	return web.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, opts, err := load(r)
		if err != nil {
			status := web.StatusOf(err)
			if status == 0 {
				status = http.StatusInternalServerError
			}
			http.Error(w, err.Error(), status)
			return
		}
		ServeBytes(w, r, data, opts)
	}))
}

// ProxyStreamHandler adapts an upstream binary stream opener into a framing-safe
// Laravel web.Handler. The returned *http.Response body is closed automatically.
// If an upstream read or stream copy fails after headers are committed, the error
// is reported through Laravel's error reporter and the HTTP connection is aborted
// via http.ErrAbortHandler so clients do not mistake a truncated stream for a
// completed download.
func ProxyStreamHandler(open func(r *http.Request) (*http.Response, StreamOptions, error)) web.Handler {
	return func(wr *web.Request) *web.Response {
		return web.WrapHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
				return
			}
			resp, opts, err := open(r)
			if err != nil {
				status := web.StatusOf(err)
				if status == 0 {
					status = http.StatusBadGateway
				}
				http.Error(w, err.Error(), status)
				return
			}
			if resp == nil {
				http.Error(w, "releases: nil upstream response", http.StatusBadGateway)
				return
			}
			defer func() {
				if resp.Body != nil {
					_ = resp.Body.Close()
				}
			}()
			if err := ProxyUpstreamResponse(w, r, resp, opts); err != nil {
				if r.Context().Err() == nil {
					wr.Report(err)
					panic(http.ErrAbortHandler)
				}
			}
		}))(wr)
	}
}
