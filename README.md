# laravel-go-releases

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-releases.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-releases)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Desktop release distribution kit for Go and Laravel for Go (`go.laravel.com`): SemVer parsing & channel cascading, Sparkle 2 `appcast.xml` RSS generation with EdDSA signature enforcement, Electron `latest*.yml` + Squirrel JSON feeds, per-app GitHub `SyncGate` throttling/cooldown, and framing-safe `Content-Length`/`Range` binary streaming helpers.

## Installation

```bash
go get github.com/kitze/laravel-go-releases
```

## Key Features

- **SemVer & Channel Cascading:** SemVer 2.0.0 parsing/comparison, `STABLE`/`BETA`/`ALPHA`/`DEV` classification, downward public channel cascading with isolated `DEV` channels, and `rfdev_` private bearer token generation/SHA-256 constant-time verification.
- **Sparkle 2 `appcast.xml`:** RSS 2.0 feed builder with canonical 64-byte EdDSA signature validation (`ParseEdSignature`), `SEMVER` and `NUMERIC_BUILD` version strategies, `minimumSystemVersion`, dark-mode-ready CDATA HTML release notes, and custom asset/changelog URL builders.
- **Electron & Squirrel Feeds:** `latest.yml`, `latest-mac.yml`, `latest-linux.yml` (and channel variants) YAML generators, SHA-512 YAML parser, Squirrel JSON update resolver (`200` JSON or `204 No Content`), and update filename allowlist/path-traversal protection.
- **GitHub `SyncGate`:** Thread-safe per-app sync lock with max-run lease, minimum interval throttle, failure cooldown, and constant-time GitHub `X-Hub-Signature-256` webhook verifier.
- **Framing-Safe Binary Streaming:** Byte-range (`206`/`416`) `ServeBytes`, compression-aware `ApplyProxyDownloadHeaders`, redirect-safe `FetchGitHubAssetStream` (strips GitHub `Authorization` before hitting pre-signed CDNs), plus `go.laravel.com/web` response & handler helpers.

## Quick Start

### Sparkle 2 Appcast & Electron Feeds

```go
package main

import (
	"fmt"
	"time"

	releases "github.com/kitze/laravel-go-releases"
)

func main() {
	rels := []releases.Release{
		{
			Version:     "1.2.0",
			Channel:     releases.ChannelStable,
			Notes:       "## Highlights\n- Instant auto-updates",
			PublishedAt: time.Now().UTC(),
			IsEnabled:   true,
			Assets: []releases.Asset{
				{
					Name:        "MyApp-1.2.0-mac.zip",
					Platform:    releases.PlatformDarwin,
					Size:        18432000,
					ContentType: "application/zip",
					DownloadURL: "https://cdn.example.com/MyApp-1.2.0-mac.zip",
				},
			},
		},
	}

	xmlFeed := releases.GenerateAppcastXML(rels, releases.SparkleAppcastOptions{
		Title:                "MyApp",
		Link:                 "https://example.com/myapp",
		MinimumSystemVersion: "14.0",
		VersionStrategy:      releases.SparkleStrategyNumericBuild,
	})
	fmt.Println(xmlFeed)
}
```

### Laravel for Go Integration

```go
package bootstrap

import (
	"net/http"
	"time"

	releases "github.com/kitze/laravel-go-releases"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			releases.New(),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/appcast.xml", func(r *web.Request) *web.Response {
					_ = releases.SyncGateFrom(r)
					xml := releases.GenerateAppcastXML(nil, releases.SparkleAppcastOptions{
						Title: "MyApp",
						Link:  "https://example.com",
					})
					return releases.AppcastResponse(xml, time.Minute)
				})
				route.Get("/download/{file}", releases.StreamBytesHandler(func(r *http.Request) ([]byte, releases.StreamOptions, error) {
					return loadBinary(r.PathValue("file"))
				}))
			},
		},
	}
}
```

## API Overview

| Area | Key Symbols |
| --- | --- |
| SemVer & Channels | `ParseSemver`, `CompareSemver`, `SemverGT`, `GetReleaseChannel`, `GetCandidateChannels`, `GetVisibleReleasesForChannel`, `SelectCompatibleRelease`, `GenerateDevChannelToken`, `HashDevChannelToken`, `IsDevChannelAuthorized` |
| Sparkle 2 | `GenerateAppcastXML`, `ComputeSparkleVersion`, `ParseEdSignature`, `PickMacUpdateAsset`, `GetRenderableReleaseNotes` |
| Electron & Squirrel | `GenerateLatestMacYml`, `GenerateLatestWinYml`, `GenerateLatestLinuxYml`, `GenerateLatestYmlForFilename`, `ParseElectronBuilderYmlSHA512`, `ResolveSquirrelUpdate`, `ClassifyUpdateFile`, `IsUpdateFileServable` |
| Sync & Webhooks | `NewSyncGate`, `(*SyncGate).TryStart`, `(*SyncGate).Finish`, `IsStale`, `VerifyGitHubWebhookSignature` |
| Streaming & Laravel | `ServeBytes`, `ApplyProxyDownloadHeaders`, `ProxyUpstreamResponse`, `FetchGitHubAssetStream`, `AppcastResponse`, `YAMLFeedResponse`, `SquirrelResponse`, `StreamBytesHandler`, `ProxyStreamHandler`, `New`, `From`, `SyncGateFrom` |

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
