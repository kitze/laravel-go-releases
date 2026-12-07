package releases

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	// ErrInvalidSemver is returned when a client supplies a non-SemVer version.
	ErrInvalidSemver = errors.New("releases: version is not SemVer-compatible")
	// ErrNoPlatformAssets is returned when a release has no compatible assets for a feed.
	ErrNoPlatformAssets = errors.New("releases: no compatible platform assets found")
)

// ElectronUpdateResponse is the Squirrel.Mac / Squirrel.Windows JSON feed payload.
type ElectronUpdateResponse struct {
	Name    string `json:"name"`
	Notes   string `json:"notes"`
	PubDate string `json:"pub_date"`
	URL     string `json:"url"`
}

// BuildElectronUpdateResponse builds a Squirrel JSON update response for rel.
func BuildElectronUpdateResponse(rel Release, downloadURL string) ElectronUpdateResponse {
	return ElectronUpdateResponse{
		Name:    rel.Version,
		Notes:   GetRenderableReleaseNotes(rel.Notes),
		PubDate: rel.PublishedAt.UTC().Format(time.RFC3339Nano),
		URL:     downloadURL,
	}
}

// ResolveSquirrelUpdate evaluates whether an Electron/Squirrel client running
// currentVersion has a newer compatible release available.
// When up-to-date or no compatible release exists, it returns (nil, sel, nil),
// signaling HTTP 204 No Content.
func ResolveSquirrelUpdate(
	releases []Release,
	currentVersion string,
	req ReleaseRequest,
	downloadURLFunc func(rel Release, asset Asset) string,
) (*ElectronUpdateResponse, *SelectedRelease, error) {
	if _, ok := ParseSemver(currentVersion); !ok {
		return nil, nil, ErrInvalidSemver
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

func pushYmlFileEntry(lines *[]string, asset Asset) {
	*lines = append(*lines, fmt.Sprintf("  - url: %s", asset.Name))
	if asset.SHA512 != "" {
		*lines = append(*lines, fmt.Sprintf("    sha512: %s", asset.SHA512))
	}
	*lines = append(*lines, fmt.Sprintf("    size: %d", asset.Size))
}

func pushYmlPathAndSha(lines *[]string, mainAsset Asset) {
	*lines = append(*lines, fmt.Sprintf("path: %s", mainAsset.Name))
	if mainAsset.SHA512 != "" {
		*lines = append(*lines, fmt.Sprintf("sha512: %s", mainAsset.SHA512))
	}
}

// GenerateLatestMacYml generates electron-updater `latest-mac.yml` content.
func GenerateLatestMacYml(rel Release, assets []Asset) (string, error) {
	var macAssets []Asset
	for _, a := range assets {
		if a.Platform == PlatformDarwin {
			macAssets = append(macAssets, a)
		}
	}
	if len(macAssets) == 0 {
		return "", fmt.Errorf("%w: darwin", ErrNoPlatformAssets)
	}
	var mainAsset *Asset
	for i := range macAssets {
		if strings.HasSuffix(strings.ToLower(macAssets[i].Name), ".zip") {
			mainAsset = &macAssets[i]
			break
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
	lines := []string{fmt.Sprintf("version: %s", rel.Version), "files:"}
	for _, a := range macAssets {
		pushYmlFileEntry(&lines, a)
	}
	pushYmlPathAndSha(&lines, *mainAsset)
	lines = append(lines, fmt.Sprintf("releaseDate: '%s'", rel.PublishedAt.UTC().Format(time.RFC3339Nano)))
	if notes := GetRenderableReleaseNotes(rel.Notes); notes != "" {
		escaped := strings.ReplaceAll(strings.ReplaceAll(notes, "\n", `\n`), "'", "''")
		lines = append(lines, fmt.Sprintf("releaseNotes: '%s'", escaped))
	}
	return strings.Join(lines, "\n"), nil
}

// GenerateLatestWinYml generates electron-updater `latest.yml` content for Windows.
func GenerateLatestWinYml(rel Release, assets []Asset) (string, error) {
	var winAssets []Asset
	for _, a := range assets {
		if a.Platform == PlatformWindows {
			winAssets = append(winAssets, a)
		}
	}
	if len(winAssets) == 0 {
		return "", fmt.Errorf("%w: windows", ErrNoPlatformAssets)
	}
	mainAsset := winAssets[0]
	for _, a := range winAssets {
		if strings.HasSuffix(strings.ToLower(a.Name), ".exe") {
			mainAsset = a
			break
		}
	}
	lines := []string{fmt.Sprintf("version: %s", rel.Version), "files:"}
	for _, a := range winAssets {
		pushYmlFileEntry(&lines, a)
	}
	pushYmlPathAndSha(&lines, mainAsset)
	lines = append(lines, fmt.Sprintf("releaseDate: '%s'", rel.PublishedAt.UTC().Format(time.RFC3339Nano)))
	return strings.Join(lines, "\n"), nil
}

// GenerateLatestLinuxYml generates electron-updater `latest-linux.yml` content.
func GenerateLatestLinuxYml(rel Release, assets []Asset) (string, error) {
	var linuxAssets []Asset
	for _, a := range assets {
		if a.Platform == PlatformLinux {
			linuxAssets = append(linuxAssets, a)
		}
	}
	if len(linuxAssets) == 0 {
		return "", fmt.Errorf("%w: linux", ErrNoPlatformAssets)
	}
	mainAsset := linuxAssets[0]
	for _, a := range linuxAssets {
		if strings.HasSuffix(strings.ToLower(a.Name), ".appimage") {
			mainAsset = a
			break
		}
	}
	lines := []string{fmt.Sprintf("version: %s", rel.Version), "files:"}
	for _, a := range linuxAssets {
		pushYmlFileEntry(&lines, a)
	}
	pushYmlPathAndSha(&lines, mainAsset)
	lines = append(lines, fmt.Sprintf("releaseDate: '%s'", rel.PublishedAt.UTC().Format(time.RFC3339Nano)))
	return strings.Join(lines, "\n"), nil
}

// GenerateLatestYmlForPlatform dispatches to GenerateLatestMacYml / WinYml / LinuxYml.
func GenerateLatestYmlForPlatform(platform string, rel Release, assets []Asset) (string, error) {
	switch platform {
	case PlatformDarwin:
		return GenerateLatestMacYml(rel, assets)
	case PlatformLinux:
		return GenerateLatestLinuxYml(rel, assets)
	case PlatformWindows:
		return GenerateLatestWinYml(rel, assets)
	default:
		return "", fmt.Errorf("%w: unsupported platform %q", ErrNoPlatformAssets, platform)
	}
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
// "beta-linux.yml") and generates its YAML body.
func GenerateLatestYmlForFilename(fileName string, releases []Release, opts ChannelOptions, fallbackChannel string) (string, *Release, error) {
	channel, platform, arch := ParseMetadataFilenameChannelAndPlatform(fileName, fallbackChannel)
	sel := SelectCompatibleRelease(releases, ReleaseRequest{
		AppType:     AppTypeElectron,
		Channel:     channel,
		Platform:    platform,
		Arch:        arch,
		Purpose:     "update",
		EnableBeta:  opts.EnableBeta,
		EnableAlpha: opts.EnableAlpha,
	})
	if sel == nil {
		sel = SelectCompatibleRelease(releases, ReleaseRequest{
			AppType:     AppTypeElectron,
			Channel:     channel,
			Platform:    platform,
			Arch:        arch,
			Purpose:     "download",
			EnableBeta:  opts.EnableBeta,
			EnableAlpha: opts.EnableAlpha,
		})
	}
	if sel == nil {
		return "", nil, ErrNoPlatformAssets
	}
	yml, err := GenerateLatestYmlForPlatform(platform, sel.Release, sel.Release.Assets)
	if err != nil {
		return "", nil, err
	}
	rel := sel.Release
	return yml, &rel, nil
}

var (
	electronMetaYmlRe = regexp.MustCompile(`(?i)^(latest|beta|alpha|dev)(-mac|-linux(-arm64)?)?\.yml$`)
	sha512Base64Re    = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)
	ymlCommentRe      = regexp.MustCompile(`\s+#.*$`)
	ymlItemURLRe      = regexp.MustCompile(`^\s*-\s+url:\s*(.+)$`)
	ymlNestedSHA512Re = regexp.MustCompile(`^\s+sha512:\s*(.+)$`)
	ymlTopPathSHARe   = regexp.MustCompile(`^(path|sha512):\s*(.+)$`)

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

func unquoteYml(s string) string {
	v := strings.TrimSpace(s)
	if len(v) >= 2 && ((v[0] == '\'' && v[len(v)-1] == '\'') || (v[0] == '"' && v[len(v)-1] == '"')) {
		return v[1 : len(v)-1]
	}
	return v
}

// ParseElectronBuilderYmlSHA512 extracts asset filename -> base64 SHA-512 pairs
// from electron-builder YAML metadata text. Only canonical 64-byte base64 digests
// are retained.
func ParseElectronBuilderYmlSHA512(text string) map[string]string {
	out := make(map[string]string)
	var currentURL, topPath, topSHA string
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := ymlCommentRe.ReplaceAllString(raw, "")
		if m := ymlItemURLRe.FindStringSubmatch(line); len(m) == 2 {
			currentURL = unquoteYml(m[1])
			continue
		}
		if m := ymlNestedSHA512Re.FindStringSubmatch(line); len(m) == 2 && currentURL != "" {
			sha := unquoteYml(m[1])
			if sha512Base64Re.MatchString(sha) {
				out[currentURL] = sha
			}
			continue
		}
		if m := ymlTopPathSHARe.FindStringSubmatch(line); len(m) == 3 {
			currentURL = ""
			if m[1] == "path" {
				topPath = unquoteYml(m[2])
			} else {
				topSHA = unquoteYml(m[2])
			}
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '\t' {
			currentURL = ""
		}
	}
	if topPath != "" && topSHA != "" && sha512Base64Re.MatchString(topSHA) {
		if _, exists := out[topPath]; !exists {
			out[topPath] = topSHA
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
