package releases

import (
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidSparkleVersion is returned by ComputeSparkleVersionChecked when a
// version cannot be safely encoded in the requested Sparkle strategy (for
// example, minor/patch >= 100 or integer overflow in NUMERIC_BUILD).
var ErrInvalidSparkleVersion = errors.New("releases: version cannot be represented in Sparkle strategy")

const (
	// SparkleStrategySemver preserves semantic versions (e.g. "1.0.16", "1.0.16b2").
	SparkleStrategySemver = "SEMVER"
	// SparkleStrategyNumericBuild encodes major*10000 + minor*100 + patch (e.g. "10016", "10016b2").
	SparkleStrategyNumericBuild = "NUMERIC_BUILD"
)

// SparkleAppcastOptions configures Sparkle 2 appcast.xml RSS feed generation.
type SparkleAppcastOptions struct {
	Title                string
	Description          string
	Link                 string
	Language             string
	MinimumSystemVersion string
	VersionStrategy      string // SparkleStrategySemver (default) or SparkleStrategyNumericBuild
	RequireEdSignature   bool
	// AssetURLFunc optionally rewrites enclosure URLs (e.g. to a CDN or download proxy).
	AssetURLFunc func(rel Release, asset Asset) string
	// ChangelogURLFunc optionally computes a sparkle:releaseNotesLink URL for a release.
	ChangelogURLFunc func(rel Release) string
}

var (
	edSignatureBase64Re   = regexp.MustCompile(`^[A-Za-z0-9+/]{86}==$`)
	edSignatureAttrRe     = regexp.MustCompile(`sparkle:edSignature="([^"]*)"`)
	whatsChangedHeadingRe = regexp.MustCompile(`(?i)^## What's Changed\s*`)
	fullChangelogOnlyRe   = regexp.MustCompile(`(?i)^\*\*Full Changelog\*\*:[ \t]*\S+[ \t]*$`)
	sparkleVerRe          = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z]+)(?:\.(\d+))?)?$`)
	mdBoldRe              = regexp.MustCompile(`\*\*(.+?)\*\*`)
	mdCodeRe              = regexp.MustCompile("`([^`]+)`")
	mdLinkRe              = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)]+)\)`)
)

// ParseEdSignature validates and extracts a canonical 64-byte base64 EdDSA signature
// from raw text or a Sparkle `sparkle:edSignature="..."` attribute string.
// Returns "" if the input is not a valid 64-byte canonical base64 signature.
func ParseEdSignature(text string) string {
	val := strings.TrimSpace(text)
	if val == "" {
		return ""
	}
	if m := edSignatureAttrRe.FindStringSubmatch(val); len(m) == 2 {
		val = strings.TrimSpace(m[1])
	}
	if !edSignatureBase64Re.MatchString(val) {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(val)
	if err != nil || len(raw) != 64 || base64.StdEncoding.EncodeToString(raw) != val {
		return ""
	}
	return val
}

// ComputeSparkleVersionChecked converts a SemVer string into a Sparkle
// `sparkle:version` using either SEMVER or NUMERIC_BUILD strategy, returning
// ErrInvalidSparkleVersion if parsing fails, if minor/patch >= 100 under
// NUMERIC_BUILD (which would collide with higher versions), or on overflow.
func ComputeSparkleVersionChecked(version, strategy string) (string, error) {
	m := sparkleVerRe.FindStringSubmatch(strings.TrimSpace(version))
	if len(m) == 0 {
		return "", fmt.Errorf("%w: %q", ErrInvalidSparkleVersion, version)
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return "", fmt.Errorf("%w: %q", ErrInvalidSparkleVersion, version)
	}
	stable := fmt.Sprintf("%d.%d.%d", maj, min, pat)
	if strategy == SparkleStrategyNumericBuild {
		if min >= 100 || pat >= 100 {
			return "", fmt.Errorf("%w: minor and patch must be < 100 for NUMERIC_BUILD (%q)", ErrInvalidSparkleVersion, version)
		}
		if maj > (math.MaxInt-9999)/10000 {
			return "", fmt.Errorf("%w: numeric build overflow (%q)", ErrInvalidSparkleVersion, version)
		}
		stable = strconv.Itoa(maj*10000 + min*100 + pat)
	}
	preTag := m[4]
	if preTag == "" {
		return stable, nil
	}
	suffix := "d"
	switch strings.ToLower(preTag) {
	case "alpha":
		suffix = "a"
	case "beta":
		suffix = "b"
	case "rc", "pre":
		suffix = "fc"
	}
	buildNum := 1
	if m[5] != "" {
		n, err := strconv.Atoi(m[5])
		if err != nil {
			if errors.Is(err, strconv.ErrRange) {
				buildNum = 255
			}
		} else if n > 0 {
			buildNum = n
			if buildNum > 255 {
				buildNum = 255
			}
		}
	}
	return fmt.Sprintf("%s%s%d", stable, suffix, buildNum), nil
}

// ComputeSparkleVersion converts a SemVer string into a Sparkle `sparkle:version`
// using either SEMVER or NUMERIC_BUILD strategy. For strict range/overflow
// validation under NUMERIC_BUILD, prefer ComputeSparkleVersionChecked.
func ComputeSparkleVersion(version, strategy string) string {
	if out, err := ComputeSparkleVersionChecked(version, strategy); err == nil {
		return out
	}
	// Fallback preserving raw version on invalid input or numeric-build overflow/range error.
	return version
}

// PickMacUpdateAsset selects the preferred macOS update asset for Sparkle
// (.zip first, then .dmg, then first Darwin asset). When requireEdSignature is true,
// assets without a valid 64-byte EdDSA signature are excluded.
func PickMacUpdateAsset(assets []Asset, requireEdSignature bool) *Asset {
	var macAssets []Asset
	for _, a := range assets {
		if a.Platform != PlatformDarwin {
			continue
		}
		if requireEdSignature && ParseEdSignature(a.EdSignature) == "" {
			continue
		}
		macAssets = append(macAssets, a)
	}
	if len(macAssets) == 0 {
		return nil
	}
	for i := range macAssets {
		if strings.HasSuffix(strings.ToLower(macAssets[i].Name), ".zip") {
			return &macAssets[i]
		}
	}
	for i := range macAssets {
		if strings.HasSuffix(strings.ToLower(macAssets[i].Name), ".dmg") {
			return &macAssets[i]
		}
	}
	return &macAssets[0]
}

// GetRenderableReleaseNotes trims release notes and returns "" when the body only
// contains an auto-generated GitHub "**Full Changelog**: ..." pointer.
func GetRenderableReleaseNotes(notes string) string {
	trimmed := strings.TrimSpace(notes)
	if trimmed == "" {
		return ""
	}
	withoutHeading := strings.TrimSpace(whatsChangedHeadingRe.ReplaceAllString(trimmed, ""))
	if fullChangelogOnlyRe.MatchString(withoutHeading) {
		return ""
	}
	return trimmed
}

// GenerateAppcastXML renders a Sparkle 2 RSS 2.0 appcast.xml document for releases.
func GenerateAppcastXML(releases []Release, opts SparkleAppcastOptions) string {
	desc := opts.Description
	if desc == "" {
		desc = "App updates"
	}
	lang := opts.Language
	if lang == "" {
		lang = "en"
	}
	strategy := opts.VersionStrategy
	if strategy == "" {
		strategy = SparkleStrategySemver
	}

	var items []string
	for _, rel := range releases {
		if rel.IsDraft {
			continue
		}
		if item := generateAppcastItem(rel, opts, strategy); item != "" {
			items = append(items, item)
		}
	}

	itemsBlock := ""
	if len(items) > 0 {
		itemsBlock = "\n" + strings.Join(items, "\n")
	}

	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" xmlns:dc="http://purl.org/dc/elements/1.1/">
  <channel>
    <title>%s</title>
    <link>%s</link>
    <description>%s</description>
    <language>%s</language>%s
  </channel>
</rss>`, escapeXML(opts.Title), escapeXML(opts.Link), escapeXML(desc), escapeXML(lang), itemsBlock)
}

func generateAppcastItem(rel Release, opts SparkleAppcastOptions, strategy string) string {
	macAsset := PickMacUpdateAsset(rel.Assets, opts.RequireEdSignature)
	if macAsset == nil {
		return ""
	}
	pubDate := rel.PublishedAt.UTC().Format("Mon, 02 Jan 2006 15:04:05 +0000")
	notes := GetRenderableReleaseNotes(rel.Notes)
	releaseNotesXML := ""
	if notes != "" {
		releaseNotesXML = formatSparkleReleaseNotes(notes)
	}
	buildVersion := ComputeSparkleVersion(rel.Version, strategy)
	downloadURL := macAsset.DownloadURL
	if opts.AssetURLFunc != nil {
		if custom := opts.AssetURLFunc(rel, *macAsset); custom != "" {
			downloadURL = custom
		}
	}
	ct := macAsset.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	enclosureAttrs := []string{
		fmt.Sprintf(`url="%s"`, escapeXML(downloadURL)),
		fmt.Sprintf(`sparkle:version="%s"`, escapeXML(buildVersion)),
		fmt.Sprintf(`sparkle:shortVersionString="%s"`, escapeXML(rel.Version)),
		fmt.Sprintf(`length="%d"`, macAsset.Size),
		fmt.Sprintf(`type="%s"`, escapeXML(ct)),
	}
	if sig := ParseEdSignature(macAsset.EdSignature); sig != "" {
		enclosureAttrs = append(enclosureAttrs, fmt.Sprintf(`sparkle:edSignature="%s"`, escapeXML(sig)))
	}

	minSysXML := ""
	if opts.MinimumSystemVersion != "" {
		minSysXML = "\n      <sparkle:minimumSystemVersion>" + escapeXML(opts.MinimumSystemVersion) + "</sparkle:minimumSystemVersion>"
	}
	changelogURL := strings.TrimSpace(rel.ChangelogURL)
	if opts.ChangelogURLFunc != nil {
		if custom := strings.TrimSpace(opts.ChangelogURLFunc(rel)); custom != "" {
			changelogURL = custom
		}
	}
	notesLinkXML := ""
	if changelogURL != "" {
		notesLinkXML = "\n      <sparkle:releaseNotesLink>" + escapeXML(changelogURL) + "</sparkle:releaseNotesLink>"
	}

	return fmt.Sprintf(`    <item>
      <title>Version %s</title>
      <pubDate>%s</pubDate>%s%s%s
      <enclosure %s />
    </item>`, escapeXML(rel.Version), pubDate, minSysXML, notesLinkXML, releaseNotesXML, strings.Join(enclosureAttrs, "\n                 "))
}

const sparkleReleaseNotesStyle = `:root {
  color-scheme: light dark;
}
body {
  margin: 0;
  padding: 12px 14px;
  color: #1f2937;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  font-size: 14px;
  line-height: 1.45;
}
h1, h2, h3 {
  margin: 0.8em 0 0.35em;
  color: #111827;
  line-height: 1.2;
}
h1 { font-size: 1.4em; }
h2 { font-size: 1.25em; }
h3 { font-size: 1.1em; }
p { margin: 0.5em 0; }
ul, ol { margin: 0.45em 0 0.75em; padding-left: 1.45em; }
li { margin: 0.25em 0; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.92em; }
a { color: #2563eb; }
@media (prefers-color-scheme: dark) {
  body { color: #e5e7eb; }
  h1, h2, h3 { color: #f9fafb; }
  a { color: #60a5fa; }
}`

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	var b strings.Builder
	b.Grow(maxBytes)
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		if b.Len()+size > maxBytes {
			break
		}
		b.WriteRune(r)
		s = s[size:]
	}
	return b.String()
}

func formatSparkleReleaseNotes(notes string) string {
	trimmed := strings.TrimSpace(notes)
	looksHTML := strings.HasPrefix(trimmed, "<")
	content := trimmed
	if !looksHTML && len(content) >= 5000 {
		content = truncateUTF8Bytes(content, 500) + "..."
	}
	var rendered string
	if looksHTML {
		rendered = content
	} else {
		bodyHTML := simpleMarkdownToHTML(content)
		rendered = fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><style>%s</style></head><body>%s</body></html>`, sparkleReleaseNotesStyle, bodyHTML)
	}
	cdata := "<![CDATA[" + strings.ReplaceAll(rendered, "]]>", "]]]]><![CDATA[>") + "]]>"
	return "\n      <description>" + cdata + "</description>"
}

func renderInlineMarkdown(s string) string {
	out := html.EscapeString(s)
	out = mdLinkRe.ReplaceAllString(out, `<a href="$2">$1</a>`)
	out = mdBoldRe.ReplaceAllString(out, `<strong>$1</strong>`)
	out = mdCodeRe.ReplaceAllString(out, `<code>$1</code>`)
	return out
}

func simpleMarkdownToHTML(md string) string {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var b strings.Builder
	inList := false
	closeList := func() {
		if inList {
			b.WriteString("</ul>\n")
			inList = false
		}
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			closeList()
			continue
		}
		switch {
		case strings.HasPrefix(line, "### "):
			closeList()
			b.WriteString("<h3>" + renderInlineMarkdown(strings.TrimPrefix(line, "### ")) + "</h3>\n")
		case strings.HasPrefix(line, "## "):
			closeList()
			b.WriteString("<h2>" + renderInlineMarkdown(strings.TrimPrefix(line, "## ")) + "</h2>\n")
		case strings.HasPrefix(line, "# "):
			closeList()
			b.WriteString("<h1>" + renderInlineMarkdown(strings.TrimPrefix(line, "# ")) + "</h1>\n")
		case strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* "):
			if !inList {
				b.WriteString("<ul>\n")
				inList = true
			}
			b.WriteString("<li>" + renderInlineMarkdown(line[2:]) + "</li>\n")
		default:
			closeList()
			b.WriteString("<p>" + renderInlineMarkdown(line) + "</p>\n")
		}
	}
	closeList()
	return b.String()
}

func escapeXML(s string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&quot;",
		"'", "&apos;",
	).Replace(s)
}
