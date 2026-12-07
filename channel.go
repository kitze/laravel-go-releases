package releases

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Core application types, release channels, and platforms.
const (
	AppTypeAndroid  = "ANDROID"
	AppTypeElectron = "ELECTRON"
	AppTypeSparkle  = "SPARKLE"

	ChannelStable = "STABLE"
	ChannelBeta   = "BETA"
	ChannelAlpha  = "ALPHA"
	ChannelDev    = "DEV"

	PlatformAndroid = "ANDROID"
	PlatformDarwin  = "DARWIN"
	PlatformWindows = "WINDOWS"
	PlatformLinux   = "LINUX"

	// DevTokenPrefix is the standard prefix for private DEV channel bearer tokens.
	DevTokenPrefix = "rfdev_"
)

// PublicChannels lists the public release channels in cascade order.
var PublicChannels = []string{ChannelStable, ChannelBeta, ChannelAlpha}

// Asset represents a downloadable release artifact.
type Asset struct {
	ID          string    `json:"id,omitempty"`
	ReleaseID   string    `json:"releaseId,omitempty"`
	Name        string    `json:"name"`
	Platform    string    `json:"platform"`
	Arch        string    `json:"arch,omitempty"`
	Size        int64     `json:"size"`
	ContentType string    `json:"contentType,omitempty"`
	DownloadURL string    `json:"downloadUrl,omitempty"`
	APIURL      string    `json:"apiUrl,omitempty"`
	EdSignature string    `json:"edSignature,omitempty"`
	SHA512      string    `json:"sha512,omitempty"`
	CreatedAt   time.Time `json:"createdAt,omitempty"`
}

// Release represents a versioned application release and its assets.
type Release struct {
	ID              string    `json:"id,omitempty"`
	AppID           string    `json:"appId,omitempty"`
	Version         string    `json:"version"`
	Channel         string    `json:"channel"`
	Notes           string    `json:"notes,omitempty"`
	PublishedAt     time.Time `json:"publishedAt"`
	GithubReleaseID string    `json:"githubReleaseId,omitempty"`
	TagName         string    `json:"tagName,omitempty"`
	IsDraft         bool      `json:"isDraft"`
	IsPrerelease    bool      `json:"isPrerelease"`
	IsEnabled       bool      `json:"isEnabled"`
	ChangelogURL    string    `json:"changelogUrl,omitempty"`
	CreatedAt       time.Time `json:"createdAt,omitempty"`
	UpdatedAt       time.Time `json:"updatedAt,omitempty"`
	Assets          []Asset   `json:"assets"`
}

// ChannelOptions controls channel cascading visibility.
type ChannelOptions struct {
	EnableBeta   bool
	EnableAlpha  bool
	ExactChannel bool
}

// ReleaseRequest describes a client download or auto-update lookup.
type ReleaseRequest struct {
	AppType     string
	Channel     string
	Platform    string
	Arch        string
	Purpose     string // "download" | "update"
	EnableBeta  bool
	EnableAlpha bool
}

// SelectedRelease pairs a chosen Release with the matched Asset.
type SelectedRelease struct {
	Release Release
	Asset   Asset
}

// PlatformDownloadOption represents one selectable download button per platform/arch.
type PlatformDownloadOption struct {
	Release Release
	Asset   Asset
	Arch    string
}

var (
	devChannelRe = regexp.MustCompile(`-dev(?:[.+-]|$)`)
	bearerRe     = regexp.MustCompile(`(?i)^Bearer\s+(\S+)\s*$`)
)

var platformAliases = map[string]string{
	"android":  PlatformAndroid,
	"apk":      PlatformAndroid,
	"darwin":   PlatformDarwin,
	"mac":      PlatformDarwin,
	"macos":    PlatformDarwin,
	"osx":      PlatformDarwin,
	"windows":  PlatformWindows,
	"win":      PlatformWindows,
	"win32":    PlatformWindows,
	"exe":      PlatformWindows,
	"linux":    PlatformLinux,
	"appimage": PlatformLinux,
	"deb":      PlatformLinux,
	"rpm":      PlatformLinux,
}

// ResolvePlatform normalizes a URL path/query platform alias to a canonical Platform constant.
func ResolvePlatform(param string) string {
	return platformAliases[strings.ToLower(strings.TrimSpace(param))]
}

// DetectPlatformFromFilename infers the target platform from an artifact filename.
func DetectPlatformFromFilename(filename string) string {
	lower := strings.ToLower(filename)
	if strings.HasSuffix(lower, ".apk") || strings.Contains(lower, "android") {
		return PlatformAndroid
	}
	if strings.HasSuffix(lower, ".dmg") || strings.HasSuffix(lower, ".pkg") ||
		strings.Contains(lower, "-mac") || strings.Contains(lower, "darwin") ||
		strings.Contains(lower, "macos") || strings.Contains(lower, "osx") ||
		(strings.HasSuffix(lower, ".zip") && (strings.Contains(lower, "mac") || strings.Contains(lower, "darwin"))) {
		return PlatformDarwin
	}
	if strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".msi") ||
		strings.Contains(lower, "-win") || strings.Contains(lower, "windows") {
		return PlatformWindows
	}
	if strings.HasSuffix(lower, ".appimage") || strings.HasSuffix(lower, ".deb") ||
		strings.HasSuffix(lower, ".rpm") || strings.HasSuffix(lower, ".snap") ||
		strings.Contains(lower, "-linux") {
		return PlatformLinux
	}
	return ""
}

// DetectArchFromFilename infers "arm64", "x64", "universal", "x86", or "" from a filename.
func DetectArchFromFilename(filename string) string {
	lower := strings.ToLower(filename)
	switch {
	case strings.Contains(lower, "arm64") || strings.Contains(lower, "aarch64"):
		return "arm64"
	case strings.Contains(lower, "x64") || strings.Contains(lower, "x86_64") || strings.Contains(lower, "amd64"):
		return "x64"
	case strings.Contains(lower, "universal"):
		return "universal"
	case strings.Contains(lower, "ia32") || strings.Contains(lower, "x86") || strings.Contains(lower, "i386"):
		return "x86"
	default:
		return ""
	}
}

// DetectPlatformFromUserAgent infers a canonical Platform constant from an HTTP User-Agent string.
func DetectPlatformFromUserAgent(ua string) string {
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "android"):
		return PlatformAndroid
	case strings.Contains(lower, "mac") || strings.Contains(lower, "darwin"):
		return PlatformDarwin
	case strings.Contains(lower, "win"):
		return PlatformWindows
	case strings.Contains(lower, "linux") || strings.Contains(lower, "ubuntu") || strings.Contains(lower, "debian"):
		return PlatformLinux
	default:
		return ""
	}
}

// IsMetadataFile reports whether filename is an electron-builder feed or blockmap metadata file.
func IsMetadataFile(filename string) bool {
	lower := strings.ToLower(filename)
	return lower == "latest-mac.yml" ||
		lower == "latest.yml" ||
		lower == "latest-linux.yml" ||
		strings.HasSuffix(lower, ".blockmap")
}

// GetReleaseChannel classifies a tag/version into DEV, ALPHA, BETA, or STABLE.
func GetReleaseChannel(tagName string) string {
	version := strings.ToLower(ParseVersion(tagName))
	if devChannelRe.MatchString(version) {
		return ChannelDev
	}
	if strings.Contains(version, "alpha") {
		return ChannelAlpha
	}
	if strings.Contains(version, "beta") || strings.Contains(version, "rc") {
		return ChannelBeta
	}
	return ChannelStable
}

// ParsePublicChannel maps a query parameter into STABLE, BETA, or ALPHA (default STABLE).
func ParsePublicChannel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "alpha":
		return ChannelAlpha
	case "beta":
		return ChannelBeta
	default:
		return ChannelStable
	}
}

// ParseChannelParam maps a query parameter into STABLE, BETA, ALPHA, or DEV (default STABLE).
func ParseChannelParam(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "dev":
		return ChannelDev
	case "alpha":
		return ChannelAlpha
	case "beta":
		return ChannelBeta
	default:
		return ChannelStable
	}
}

// GenerateDevChannelToken generates a cryptographically random private DEV channel
// token prefixed with DevTokenPrefix ("rfdev_").
func GenerateDevChannelToken() (string, error) {
	return GenerateDevChannelTokenWithPrefix(DevTokenPrefix)
}

// GenerateDevChannelTokenWithPrefix generates a 256-bit base64url token with a custom prefix.
func GenerateDevChannelTokenWithPrefix(prefix string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("releases: generate dev token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashDevChannelToken returns the lowercase hex SHA-256 hash of token for storage.
func HashDevChannelToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ReadBearerToken extracts the bearer token from an HTTP Authorization header.
func ReadBearerToken(authHeader string) string {
	m := bearerRe.FindStringSubmatch(strings.TrimSpace(authHeader))
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

// IsDevChannelAuthorized verifies presentedToken against a stored SHA-256 hex hash
// using constant-time byte comparison.
func IsDevChannelAuthorized(storedHash, presentedToken string) bool {
	if storedHash == "" || presentedToken == "" {
		return false
	}
	expected, err := hex.DecodeString(strings.TrimSpace(storedHash))
	if err != nil || len(expected) == 0 {
		return false
	}
	actual, err := hex.DecodeString(HashDevChannelToken(presentedToken))
	if err != nil {
		return false
	}
	return len(expected) == len(actual) && subtle.ConstantTimeCompare(expected, actual) == 1
}

// GetCandidateChannels computes the ordered set of channels visible to a subscriber
// on channel. DEV is strictly isolated; public channels cascade downward
// (ALPHA -> [STABLE, BETA, ALPHA] filtered by opts.EnableBeta / opts.EnableAlpha)
// unless opts.ExactChannel is true.
func GetCandidateChannels(channel string, opts ChannelOptions) []string {
	if channel == ChannelDev {
		return []string{ChannelDev}
	}
	if opts.ExactChannel {
		return []string{channel}
	}
	idx := 0
	for i, c := range PublicChannels {
		if c == channel {
			idx = i
			break
		}
	}
	out := make([]string, 0, idx+1)
	for i := 0; i <= idx; i++ {
		c := PublicChannels[i]
		if c == ChannelStable || (c == ChannelBeta && opts.EnableBeta) || (c == ChannelAlpha && opts.EnableAlpha) {
			out = append(out, c)
		}
	}
	return out
}

// GetVisibleReleasesForChannel filters non-draft, enabled releases matching the
// channel cascade and sorts them newest SemVer first.
func GetVisibleReleasesForChannel(releases []Release, channel string, opts ChannelOptions) []Release {
	if channel == "" {
		channel = ChannelStable
	}
	allowed := make(map[string]bool)
	for _, c := range GetCandidateChannels(channel, opts) {
		allowed[c] = true
	}
	visible := make([]Release, 0, len(releases))
	for _, r := range releases {
		if !r.IsDraft && r.IsEnabled && allowed[r.Channel] {
			visible = append(visible, r)
		}
	}
	return SortReleasesByVersionDesc(visible)
}

// GetVisibleReleaseHistory enforces a history limit (nil or 0 keeps latest only,
// positive N keeps latest + N older releases, negative keeps all).
func GetVisibleReleaseHistory(releases []Release, limit *int) []Release {
	if limit != nil && *limit < 0 {
		return releases
	}
	oldCount := 0
	if limit != nil && *limit > 0 {
		oldCount = *limit
	}
	maxLen := oldCount + 1
	if len(releases) <= maxLen {
		return releases
	}
	return releases[:maxLen]
}

// GetArchitectureCandidates selects exact arch matches, falling back to "universal"
// or compatible untagged assets.
func GetArchitectureCandidates(assets []Asset, platform, preferredArch string, unknownArchIsCompatible bool) []Asset {
	if preferredArch == "" {
		out := make([]Asset, len(assets))
		copy(out, assets)
		return out
	}
	var exact []Asset
	for _, a := range assets {
		if a.Arch == preferredArch {
			exact = append(exact, a)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	var fallback []Asset
	for _, a := range assets {
		if a.Arch == "universal" {
			fallback = append(fallback, a)
			continue
		}
		if a.Arch == "" && (unknownArchIsCompatible || preferredArch == "x64" || strings.EqualFold(platform, "android")) {
			fallback = append(fallback, a)
		}
	}
	return fallback
}

// GetPrimaryDownloadAsset selects the preferred installer asset for platform/arch.
func GetPrimaryDownloadAsset(assets []Asset, platform, preferredArch string) *Asset {
	candidates := GetArchitectureCandidates(assets, platform, preferredArch, true)
	if len(candidates) == 0 {
		return nil
	}
	findExt := func(ext string) *Asset {
		for i := range candidates {
			if strings.HasSuffix(strings.ToLower(candidates[i].Name), ext) {
				return &candidates[i]
			}
		}
		return nil
	}
	switch strings.ToLower(platform) {
	case "darwin":
		if a := findExt(".dmg"); a != nil {
			return a
		}
		if a := findExt(".pkg"); a != nil {
			return a
		}
	case "android":
		if a := findExt(".apk"); a != nil {
			return a
		}
	case "windows":
		if a := findExt(".exe"); a != nil {
			return a
		}
	case "linux":
		if a := findExt(".appimage"); a != nil {
			return a
		}
		if a := findExt(".deb"); a != nil {
			return a
		}
	}
	return &candidates[0]
}

// FindCompatibleAsset finds the best matching asset inside a single release for req.
func FindCompatibleAsset(assets []Asset, req ReleaseRequest) *Asset {
	var platformAssets []Asset
	for _, a := range assets {
		if a.Platform == req.Platform {
			platformAssets = append(platformAssets, a)
		}
	}
	electronUpdate := req.Purpose == "update" && req.AppType == AppTypeElectron
	if electronUpdate {
		ext := ""
		switch req.Platform {
		case PlatformDarwin:
			ext = ".zip"
		case PlatformWindows:
			ext = ".exe"
		case PlatformLinux:
			ext = ".appimage"
		case PlatformAndroid:
			ext = ".apk"
		}
		var filtered []Asset
		for _, a := range platformAssets {
			if strings.HasSuffix(strings.ToLower(a.Name), ext) {
				filtered = append(filtered, a)
			}
		}
		platformAssets = filtered
	}
	arch := req.Arch
	if arch == "" && req.Platform == PlatformDarwin && req.Purpose == "download" {
		arch = "x64"
	}
	candidates := GetArchitectureCandidates(platformAssets, strings.ToLower(req.Platform), arch, req.AppType != AppTypeElectron)
	if electronUpdate {
		if len(candidates) == 0 {
			return nil
		}
		return &candidates[0]
	}
	return GetPrimaryDownloadAsset(candidates, strings.ToLower(req.Platform), "")
}

// SelectCompatibleRelease returns the newest visible release containing a compatible asset.
func SelectCompatibleRelease(releases []Release, req ReleaseRequest) *SelectedRelease {
	visible := GetVisibleReleasesForChannel(releases, req.Channel, ChannelOptions{
		EnableBeta:  req.EnableBeta,
		EnableAlpha: req.EnableAlpha,
	})
	for _, rel := range visible {
		if asset := FindCompatibleAsset(rel.Assets, req); asset != nil {
			return &SelectedRelease{Release: rel, Asset: *asset}
		}
	}
	if req.Arch == "" && req.Platform == PlatformDarwin && req.Purpose == "download" {
		armReq := req
		armReq.Arch = "arm64"
		for _, rel := range visible {
			if asset := FindCompatibleAsset(rel.Assets, armReq); asset != nil {
				return &SelectedRelease{Release: rel, Asset: *asset}
			}
		}
	}
	return nil
}

// GetPlatformDownloadOptions enumerates deduplicated per-platform/arch download choices.
func GetPlatformDownloadOptions(releases []Release, appType, channel string, opts ChannelOptions) []PlatformDownloadOption {
	type targetKey struct {
		platform string
		arch     string
	}
	seenTargets := make(map[targetKey]bool)
	var targets []targetKey
	for _, rel := range releases {
		for _, asset := range rel.Assets {
			var arches []string
			if asset.Platform != PlatformAndroid && asset.Arch == "universal" {
				arches = []string{"x64", "arm64"}
			} else if asset.Arch != "" {
				arches = []string{asset.Arch}
			} else if appType == AppTypeElectron {
				arches = []string{"x64"}
			} else {
				arches = []string{""}
			}
			for _, arch := range arches {
				tk := targetKey{platform: asset.Platform, arch: arch}
				if !seenTargets[tk] {
					seenTargets[tk] = true
					targets = append(targets, tk)
				}
			}
		}
	}
	seenSelected := make(map[string]bool)
	var out []PlatformDownloadOption
	for _, tk := range targets {
		match := SelectCompatibleRelease(releases, ReleaseRequest{
			AppType:     appType,
			Channel:     channel,
			Platform:    tk.platform,
			Arch:        tk.arch,
			Purpose:     "download",
			EnableBeta:  opts.EnableBeta,
			EnableAlpha: opts.EnableAlpha,
		})
		if match == nil {
			continue
		}
		key := fmt.Sprintf("%s:%s:%s", tk.platform, match.Release.Version, match.Asset.Name)
		if seenSelected[key] {
			continue
		}
		seenSelected[key] = true
		arch := match.Asset.Arch
		if arch == "" && tk.arch != "" {
			arch = tk.arch
		}
		out = append(out, PlatformDownloadOption{
			Release: match.Release,
			Asset:   match.Asset,
			Arch:    arch,
		})
	}
	return out
}
