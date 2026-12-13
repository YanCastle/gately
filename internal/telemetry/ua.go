package telemetry

import (
	"strings"
	"sync"
)

// 设备类型。User-Agent 只能可靠区分手机、平板与桌面，爬虫与 HTTP 客户端另列。
const (
	DeviceDesktop = "desktop"
	DeviceMobile  = "mobile"
	DeviceTablet  = "tablet"
	DeviceBot     = "bot"
	DeviceAPI     = "api"
	DeviceUnknown = "unknown"
)

// 平台。
const (
	PlatformIOS      = "ios"
	PlatformAndroid  = "android"
	PlatformWindows  = "windows"
	PlatformMacOS    = "macos"
	PlatformLinux    = "linux"
	PlatformChromeOS = "chromeos"
	PlatformOther    = "other"
)

// 网络类型。只有客户端在 User-Agent 中显式写了 WIFI 或 4G/5G 等才可判断，
// 绝大多数浏览器的 User-Agent 不带这个信息，此时为 unknown。
const (
	NetworkWiFi     = "wifi"
	NetworkCellular = "cellular"
	NetworkUnknown  = "unknown"
)

// UAInfo 是从 User-Agent 与 Client Hints 解析出的设备信息。
type UAInfo struct {
	DeviceType  string
	Platform    string
	NetworkType string
}

// uaCacheKey 是解析缓存的键：同一站点的 User-Agent 重复率很高，稳态下每个请求只是一次查表。
type uaCacheKey struct {
	ua       string
	mobile   string
	platform string
}

// uaCacheLimit 限制缓存条数，超过时整体清空（缓存只是性能优化，清空不影响结果）。
const uaCacheLimit = 1024

var uaCache = struct {
	sync.RWMutex
	m map[uaCacheKey]UAInfo
}{m: map[uaCacheKey]UAInfo{}}

// ParseUA 解析 User-Agent；mobile、platform 为 Client Hints 的 Sec-CH-UA-Mobile 与
// Sec-CH-UA-Platform，可为空。设备类型以 Client Hints 为准，平台与网络类型回退到 User-Agent。
func ParseUA(ua, mobile, platform string) UAInfo {
	key := uaCacheKey{ua: ua, mobile: mobile, platform: platform}
	uaCache.RLock()
	info, ok := uaCache.m[key]
	uaCache.RUnlock()
	if ok {
		return info
	}
	info = parseUA(ua, mobile, platform)
	uaCache.Lock()
	if len(uaCache.m) >= uaCacheLimit {
		uaCache.m = map[uaCacheKey]UAInfo{}
	}
	uaCache.m[key] = info
	uaCache.Unlock()
	return info
}

func parseUA(ua, mobile, platform string) UAInfo {
	s := strings.ToLower(ua)
	info := UAInfo{DeviceType: DeviceUnknown, Platform: PlatformOther, NetworkType: NetworkUnknown}
	switch {
	case s == "":
		info.DeviceType = DeviceAPI
	case hasAnyToken(s, apiTokens):
		info.DeviceType = DeviceAPI
	case hasAnyToken(s, botTokens):
		info.DeviceType = DeviceBot
	case hasToken(s, "ipad") || hasToken(s, "tablet") || (hasToken(s, "android") && !hasToken(s, "mobile")):
		info.DeviceType = DeviceTablet
	case hasToken(s, "iphone") || hasToken(s, "ipod") || hasToken(s, "windows phone") ||
		hasToken(s, "mobile") || hasToken(s, "android"):
		info.DeviceType = DeviceMobile
	case hasToken(s, "windows nt") || hasToken(s, "macintosh") || hasToken(s, "x11") ||
		hasToken(s, "linux") || hasToken(s, "cros"):
		info.DeviceType = DeviceDesktop
	}

	switch {
	case hasToken(s, "iphone") || hasToken(s, "ipad") || hasToken(s, "ipod"):
		info.Platform = PlatformIOS
	case hasToken(s, "android"):
		info.Platform = PlatformAndroid
	case hasToken(s, "cros"):
		info.Platform = PlatformChromeOS
	case hasToken(s, "windows nt") || hasToken(s, "windows phone"):
		info.Platform = PlatformWindows
	case hasToken(s, "macintosh") || hasToken(s, "mac os x"):
		info.Platform = PlatformMacOS
	case hasToken(s, "x11") || hasToken(s, "linux"):
		info.Platform = PlatformLinux
	}

	// Client Hints 比 User-Agent 更准：平台与移动标记以它为准
	switch cleanHint(platform) {
	case "android":
		info.Platform = PlatformAndroid
	case "ios":
		info.Platform = PlatformIOS
	case "macos":
		info.Platform = PlatformMacOS
	case "windows":
		info.Platform = PlatformWindows
	case "linux":
		info.Platform = PlatformLinux
	case "chrome os":
		info.Platform = PlatformChromeOS
	}
	if strings.TrimSpace(mobile) == "?1" && (info.DeviceType == DeviceDesktop || info.DeviceType == DeviceUnknown) {
		info.DeviceType = DeviceMobile
	}

	switch {
	case hasToken(s, "wifi") || hasToken(s, "wlan"):
		info.NetworkType = NetworkWiFi
	case hasAnyToken(s, cellularTokens):
		info.NetworkType = NetworkCellular
	}
	return info
}

// apiTokens 为命令行工具与程序化客户端的 User-Agent 特征。
var apiTokens = []string{
	"curl", "wget", "httpie", "python-requests", "python-urllib", "aiohttp", "go-http-client",
	"okhttp", "axios", "node-fetch", "undici", "libwww", "java/", "dart:io", "postmanruntime",
	"powershell", "httpclient",
}

// botTokens 为搜索引擎与爬虫的 User-Agent 特征。
var botTokens = []string{
	"bot", "spider", "crawler", "crawl", "slurp", "bingpreview", "headlesschrome", "phantomjs",
	"scrapy", "facebookexternalhit", "semrush", "ahrefs", "petalsearch", "bytespider",
}

// cellularTokens 为客户端显式标注的移动网络类型。
var cellularTokens = []string{"5g", "4g", "lte", "3g", "2g", "edge"}

// cleanHint 去掉 Client Hints 值两端的引号与空白并转小写。
func cleanHint(v string) string {
	return strings.ToLower(strings.Trim(strings.TrimSpace(v), "\""))
}

// hasAnyToken 判断 s 中是否出现任意一个 token。
func hasAnyToken(s string, tokens []string) bool {
	for _, t := range tokens {
		if hasToken(s, t) {
			return true
		}
	}
	return false
}

// hasToken 判断 s 中是否出现以非字母数字字符（或首尾）分隔的 token，避免 "bot" 命中 "robotics"。
func hasToken(s, token string) bool {
	for i := 0; i <= len(s)-len(token); i++ {
		if s[i:i+len(token)] != token {
			continue
		}
		if i > 0 && isTokenChar(s[i-1]) {
			continue
		}
		if end := i + len(token); end < len(s) && isTokenChar(s[end]) {
			continue
		}
		return true
	}
	return false
}

// isTokenChar 判断 c 是否属于 token 内的字符（小写字母或数字）。
func isTokenChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
