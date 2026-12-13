package releases

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	// ErrInvalidSemver is returned when a client supplies a non-SemVer version.
	ErrInvalidSemver = errors.New("releases: version is not SemVer-compatible")
	// ErrNoPlatformAssets is returned when a release has no compatible assets for a feed.
	ErrNoPlatformAssets = errors.New("releases: no compatible platform assets found")
	// ErrMissingChecksum is returned when an Electron feed artifact is missing a valid SHA-512 checksum.
	ErrMissingChecksum = errors.New("releases: artifact missing valid sha512 checksum")
	// ErrUnsupportedSquirrelPlatform is returned when ResolveSquirrelUpdate is called for a platform
	// that does not use the Squirrel.Mac JSON update feed protocol (e.g. Squirrel.Windows uses RELEASES + .nupkg).
	ErrUnsupportedSquirrelPlatform = errors.New("releases: Squirrel JSON feed only supports Squirrel.Mac (DARWIN)")
)

// ElectronUpdateResponse is the Squirrel.Mac JSON feed payload.
type ElectronUpdateResponse struct {
	Name    string `json:"name"`
	Notes   string `json:"notes"`
	PubDate string `json:"pub_date"`
	URL     string `json:"url"`
}

// BuildElectronUpdateResponse builds a Squirrel.Mac JSON update response for rel.
func BuildElectronUpdateResponse(rel Release, downloadURL string) ElectronUpdateResponse {
	return ElectronUpdateResponse{
		Name:    rel.Version,
		Notes:   GetRenderableReleaseNotes(rel.Notes),
		PubDate: rel.PublishedAt.UTC().Format(time.RFC3339Nano),
		URL:     downloadURL,
	}
}

// ResolveSquirrelUpdate evaluates whether a Squirrel.Mac client running
// currentVersion has a newer compatible macOS release available.
// When up-to-date or no compatible release exists, it returns (nil, sel, nil),
// signaling HTTP 204 No Content.
//
// Only PlatformDarwin is supported; native Squirrel.Windows clients consume a
// RELEASES manifest and .nupkg packages rather than the Squirrel.Mac JSON feed,
// so non-Darwin requests return ErrUnsupportedSquirrelPlatform.
func ResolveSquirrelUpdate(
	releases []Release,
	currentVersion string,
	req ReleaseRequest,
	downloadURLFunc func(rel Release, asset Asset) string,
) (*ElectronUpdateResponse, *SelectedRelease, error) {
	if _, ok := ParseSemver(currentVersion); !ok {
		return nil, nil, ErrInvalidSemver
	}
	if req.Platform != PlatformDarwin {
		return nil, nil, fmt.Errorf("%w: %q", ErrUnsupportedSquirrelPlatform, req.Platform)
	}
	if req.Purpose == "" {
		req.Purpose = "update"
	}
	if req.AppType == "" {
		req.AppType = AppTypeElectron
	}
	sel := SelectCompatibleRelease(releases, req)
	if sel == nil {
		return nil, nil, nil
	}
	if !SemverGT(sel.Release.Version, currentVersion) {
		return nil, sel, nil
	}
	dlURL := sel.Asset.DownloadURL
	if downloadURLFunc != nil {
		if custom := downloadURLFunc(sel.Release, sel.Asset); custom != "" {
			dlURL = custom
		}
	}
	resp := BuildElectronUpdateResponse(sel.Release, dlURL)
	return &resp, sel, nil
}

func validateSHA512(sha string) (string, bool) {
	val := strings.TrimSpace(sha)
	if !sha512Base64Re.MatchString(val) {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(raw) != 64 || base64.StdEncoding.EncodeToString(raw) != val {
		return "", false
	}
	return val, true
}

func filterElectronFeedAssets(assets []Asset, platform string) []Asset {
	out := make([]Asset, 0, len(assets))
	for _, a := range assets {
		if a.Platform != platform {
			continue
		}
		if isMetadataAssetName(a.Name) || ClassifyUpdateFile(a.Name) != "artifact" {
			continue
		}
		out = append(out, a)
	}
	return out
}

func matchPreferredMain(assets []Asset, preferred *Asset) *Asset {
	if preferred == nil {
		return nil
	}
	for i := range assets {
		if assets[i].Name == preferred.Name && (preferred.ID == "" || assets[i].ID == preferred.ID) {
			return &assets[i]
		}
	}
	return nil
}

type electronYmlFile struct {
	URL    string `yaml:"url"`
	SHA512 string `yaml:"sha512"`
	Size   int64  `yaml:"size"`
}

func buildElectronYml(rel Release, feedAssets []Asset, mainAsset Asset, includeNotes bool) (string, error) {
	mainSHA, ok := validateSHA512(mainAsset.SHA512)
	if !ok {
		return "", fmt.Errorf("%w: %s", ErrMissingChecksum, mainAsset.Name)
	}
	files := make([]electronYmlFile, 0, len(feedAssets))
	for _, a := range feedAssets {
		sha, ok := validateSHA512(a.SHA512)
		if !ok {
			return "", fmt.Errorf("%w: %s", ErrMissingChecksum, a.Name)
		}
		files = append(files, electronYmlFile{
			URL:    a.Name,
			SHA512: sha,
			Size:   a.Size,
		})
	}

	root := &yaml.Node{Kind: yaml.MappingNode}
	addScalar := func(key, val string, style yaml.Style) {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val, Style: style},
		)
	}
	addScalar("version", rel.Version, 0)

	var filesNode yaml.Node
	if err := filesNode.Encode(files); err != nil {
		return "", err
	}
	root.Content = append(root.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "files"},
		&filesNode,
	)

	addScalar("path", mainAsset.Name, 0)
	addScalar("sha512", mainSHA, 0)
	addScalar("releaseDate", rel.PublishedAt.UTC().Format(time.RFC3339Nano), yaml.SingleQuotedStyle)

	if includeNotes {
		if notes := GetRenderableReleaseNotes(rel.Notes); notes != "" {
			normalized := strings.ReplaceAll(notes, "\r\n", "\n")
			style := yaml.Style(0)
			if strings.Contains(normalized, "\n") {
				style = yaml.LiteralStyle
			}
			addScalar("releaseNotes", normalized, style)
		}
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root); err != nil {
		_ = enc.Close()
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

func generateLatestMacYml(rel Release, assets []Asset, preferredMain *Asset) (string, error) {
	macAssets := filterElectronFeedAssets(assets, PlatformDarwin)
	if len(macAssets) == 0 {
		return "", fmt.Errorf("%w: darwin", ErrNoPlatformAssets)
	}
	mainAsset := matchPreferredMain(macAssets, preferredMain)
	if mainAsset == nil {
		for i := range macAssets {
			if strings.HasSuffix(strings.ToLower(macAssets[i].Name), ".zip") {
				mainAsset = &macAssets[i]
				break
			}
		}
	}
	if mainAsset == nil {
		for i := range macAssets {
			if strings.HasSuffix(strings.ToLower(macAssets[i].Name), ".dmg") {
				mainAsset = &macAssets[i]
				break
			}
		}
	}
	if mainAsset == nil {
		return "", fmt.Errorf("%w: no .zip or .dmg macOS asset found", ErrNoPlatformAssets)
	}
	return buildElectronYml(rel, macAssets, *mainAsset, true)
}

// GenerateLatestMacYml generates electron-updater `latest-mac.yml` content.
func GenerateLatestMacYml(rel Release, assets []Asset) (string, error) {
	return generateLatestMacYml(rel, assets, nil)
}

func generateLatestWinYml(rel Release, assets []Asset, preferredMain *Asset) (string, error) {
	winAssets := filterElectronFeedAssets(assets, PlatformWindows)
	if len(winAssets) == 0 {
		return "", fmt.Errorf("%w: windows", ErrNoPlatformAssets)
	}
	mainAsset := matchPreferredMain(winAssets, preferredMain)
	if mainAsset == nil {
		mainAsset = &winAssets[0]
		for i := range winAssets {
			if strings.HasSuffix(strings.ToLower(winAssets[i].Name), ".exe") {
				mainAsset = &winAssets[i]
				break
			}
		}
	}
	return buildElectronYml(rel, winAssets, *mainAsset, false)
}

// GenerateLatestWinYml generates electron-updater `latest.yml` content for Windows.
func GenerateLatestWinYml(rel Release, assets []Asset) (string, error) {
	return generateLatestWinYml(rel, assets, nil)
}

func generateLatestLinuxYml(rel Release, assets []Asset, preferredMain *Asset) (string, error) {
	linuxAssets := filterElectronFeedAssets(assets, PlatformLinux)
	if len(linuxAssets) == 0 {
		return "", fmt.Errorf("%w: linux", ErrNoPlatformAssets)
	}
	mainAsset := matchPreferredMain(linuxAssets, preferredMain)
	if mainAsset == nil {
		mainAsset = &linuxAssets[0]
		for i := range linuxAssets {
			if strings.HasSuffix(strings.ToLower(linuxAssets[i].Name), ".appimage") {
				mainAsset = &linuxAssets[i]
				break
			}
		}
	}
	return buildElectronYml(rel, linuxAssets, *mainAsset, false)
}

// GenerateLatestLinuxYml generates electron-updater `latest-linux.yml` content.
func GenerateLatestLinuxYml(rel Release, assets []Asset) (string, error) {
	return generateLatestLinuxYml(rel, assets, nil)
}

func generateLatestYmlForPlatform(platform string, rel Release, assets []Asset, preferredMain *Asset) (string, error) {
	switch platform {
	case PlatformDarwin:
		return generateLatestMacYml(rel, assets, preferredMain)
	case PlatformLinux:
		return generateLatestLinuxYml(rel, assets, preferredMain)
	case PlatformWindows:
		return generateLatestWinYml(rel, assets, preferredMain)
	default:
		return "", fmt.Errorf("%w: unsupported platform %q", ErrNoPlatformAssets, platform)
	}
}

// GenerateLatestYmlForPlatform dispatches to GenerateLatestMacYml / WinYml / LinuxYml.
func GenerateLatestYmlForPlatform(platform string, rel Release, assets []Asset) (string, error) {
	return generateLatestYmlForPlatform(platform, rel, assets, nil)
}

// ParseMetadataFilenameChannelAndPlatform parses electron-builder feed filenames
// such as "latest.yml", "latest-mac.yml", "beta-linux-arm64.yml", "dev-mac.yml".
func ParseMetadataFilenameChannelAndPlatform(fileName, fallbackChannel string) (channel, platform, arch string) {
	lower := strings.ToLower(strings.TrimSpace(fileName))
	channel = fallbackChannel
	if channel == "" {
		channel = ChannelStable
	}
	switch {
	case strings.HasPrefix(lower, "dev"):
		channel = ChannelDev
	case strings.HasPrefix(lower, "alpha"):
		channel = ChannelAlpha
	case strings.HasPrefix(lower, "beta"):
		channel = ChannelBeta
	}
	platform = PlatformWindows
	if strings.Contains(lower, "-mac") {
		platform = PlatformDarwin
	} else if strings.Contains(lower, "-linux") {
		platform = PlatformLinux
	}
	if strings.Contains(lower, "-arm64") {
		arch = "arm64"
	} else if strings.Contains(lower, "-x64") {
		arch = "x64"
	}
	return channel, platform, arch
}

// GenerateLatestYmlForFilename resolves the newest compatible release for an
// electron-builder metadata filename (e.g. "latest-mac.yml", "latest.yml",
// "beta-linux.yml", "latest-linux-arm64.yml") and generates its YAML body.
func GenerateLatestYmlForFilename(fileName string, releases []Release, opts ChannelOptions, fallbackChannel string) (string, *Release, error) {
	channel, platform, arch := ParseMetadataFilenameChannelAndPlatform(fileName, fallbackChannel)
	sel := SelectCompatibleRelease(releases, ReleaseRequest{
		AppType:      AppTypeElectron,
		Channel:      channel,
		Platform:     platform,
		Arch:         arch,
		Purpose:      "update",
		EnableBeta:   opts.EnableBeta,
		EnableAlpha:  opts.EnableAlpha,
		ExactChannel: opts.ExactChannel,
	})
	if sel == nil {
		sel = SelectCompatibleRelease(releases, ReleaseRequest{
			AppType:      AppTypeElectron,
			Channel:      channel,
			Platform:     platform,
			Arch:         arch,
			Purpose:      "download",
			EnableBeta:   opts.EnableBeta,
			EnableAlpha:  opts.EnableAlpha,
			ExactChannel: opts.ExactChannel,
		})
	}
	if sel == nil {
		return "", nil, ErrNoPlatformAssets
	}
	feedAssets := sel.Release.Assets
	if arch != "" {
		platformAssets := filterElectronFeedAssets(sel.Release.Assets, platform)
		feedAssets = GetArchitectureCandidates(platformAssets, strings.ToLower(platform), arch, false)
		if matchPreferredMain(feedAssets, &sel.Asset) == nil {
			feedAssets = append([]Asset{sel.Asset}, feedAssets...)
		}
	}
	yml, err := generateLatestYmlForPlatform(platform, sel.Release, feedAssets, &sel.Asset)
	if err != nil {
		return "", nil, err
	}
	rel := sel.Release
	return yml, &rel, nil
}

var (
	electronMetaYmlRe = regexp.MustCompile(`(?i)^(latest|beta|alpha|dev)(-mac|-linux(-arm64)?)?\.yml$`)
	sha512Base64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)

	updateArtifactExts = []string{
		".zip", ".dmg", ".delta", ".pkg", ".tar.gz", ".tar.xz", ".tar.bz2",
		".exe", ".msi", ".nupkg", ".appimage", ".deb", ".rpm", ".snap",
	}
	updateMetadataExts = []string{".yml", ".yaml", ".blockmap", ".sig"}
)

// IsElectronBuilderMetadataYml reports whether name matches an electron-builder
// YAML feed filename (`latest.yml`, `latest-mac.yml`, `beta-linux-arm64.yml`, etc.).
func IsElectronBuilderMetadataYml(name string) bool {
	return electronMetaYmlRe.MatchString(name)
}

type parsedElectronBuilderYml struct {
	Files []struct {
		URL    string `yaml:"url"`
		SHA512 string `yaml:"sha512"`
	} `yaml:"files"`
	Path   string `yaml:"path"`
	SHA512 string `yaml:"sha512"`
}

// ParseElectronBuilderYmlSHA512 extracts asset filename -> base64 SHA-512 pairs
// from electron-builder YAML metadata text. Only canonical 64-byte base64 digests
// are retained, and per-file entries take precedence over legacy top-level fields.
func ParseElectronBuilderYmlSHA512(text string) map[string]string {
	out := make(map[string]string)
	var doc parsedElectronBuilderYml
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return out
	}
	for _, f := range doc.Files {
		u := strings.TrimSpace(f.URL)
		if u == "" {
			continue
		}
		if sha, ok := validateSHA512(f.SHA512); ok {
			out[u] = sha
		}
	}
	topPath := strings.TrimSpace(doc.Path)
	if topPath != "" {
		if sha, ok := validateSHA512(doc.SHA512); ok {
			if _, exists := out[topPath]; !exists {
				out[topPath] = sha
			}
		}
	}
	return out
}

// ClassifyUpdateFile classifies an updater asset filename as "artifact", "metadata",
// or "" (disallowed / path traversal rejected).
func ClassifyUpdateFile(fileName string) string {
	if fileName == "" || strings.Contains(fileName, "/") || strings.Contains(fileName, `\`) || strings.Contains(fileName, "..") {
		return ""
	}
	lower := strings.ToLower(fileName)
	if lower == "releases" {
		return "metadata"
	}
	for _, ext := range updateMetadataExts {
		if strings.HasSuffix(lower, ext) {
			return "metadata"
		}
	}
	for _, ext := range updateArtifactExts {
		if strings.HasSuffix(lower, ext) {
			return "artifact"
		}
	}
	return ""
}

// IsUpdateFileServable reports whether fileName may be served by an update download endpoint.
// Artifacts are blocked if requireLicenseForDownload is true and the file is not a tracked release asset.
func IsUpdateFileServable(fileName string, requireLicenseForDownload, isTrackedAsset bool) bool {
	kind := ClassifyUpdateFile(fileName)
	if kind == "" {
		return false
	}
	if kind == "artifact" && requireLicenseForDownload && !isTrackedAsset {
		return false
	}
	return true
}
