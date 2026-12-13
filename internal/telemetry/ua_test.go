package telemetry

import "testing"

// ParseUA 需要区分桌面、手机、平板、爬虫与程序化客户端，并从 Client Hints 覆盖平台。
func TestParseUA(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ua       string
		mobile   string
		platform string
		want     UAInfo
	}{
		{
			name: "Chrome on Windows",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
			want: UAInfo{DeviceDesktop, PlatformWindows, NetworkUnknown},
		},
		{
			name: "iPhone Safari",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
			want: UAInfo{DeviceMobile, PlatformIOS, NetworkUnknown},
		},
		{
			name: "iPad",
			ua:   "Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
			want: UAInfo{DeviceTablet, PlatformIOS, NetworkUnknown},
		},
		{
			name: "Android tablet without Mobile token",
			ua:   "Mozilla/5.0 (Linux; Android 13; SM-X700) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
			want: UAInfo{DeviceTablet, PlatformAndroid, NetworkUnknown},
		},
		{
			name: "Android phone",
			ua:   "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
			want: UAInfo{DeviceMobile, PlatformAndroid, NetworkUnknown},
		},
		{
			name: "curl",
			ua:   "curl/8.4.0",
			want: UAInfo{DeviceAPI, PlatformOther, NetworkUnknown},
		},
		{
			name: "empty UA",
			ua:   "",
			want: UAInfo{DeviceAPI, PlatformOther, NetworkUnknown},
		},
		{
			name: "Googlebot",
			ua:   "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
			want: UAInfo{DeviceBot, PlatformOther, NetworkUnknown},
		},
		{
			name: "robotics is not a bot token",
			ua:   "Mozilla/5.0 (Windows NT 10.0) Robotics/1.0",
			want: UAInfo{DeviceDesktop, PlatformWindows, NetworkUnknown},
		},
		{
			name: "UA carrying an explicit 4G token",
			ua:   "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A; 4G) Mobile Safari/537.36",
			want: UAInfo{DeviceMobile, PlatformAndroid, NetworkCellular},
		},
		{
			name: "UA carrying an explicit WIFI token",
			ua:   "Mozilla/5.0 (Linux; Android 10; WIFI) Mobile Safari/537.36",
			want: UAInfo{DeviceMobile, PlatformAndroid, NetworkWiFi},
		},
		{
			name:     "Client Hints mobile mark overrides desktop UA",
			ua:       "Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0",
			mobile:   "?1",
			platform: "\"Android\"",
			want:     UAInfo{DeviceMobile, PlatformAndroid, NetworkUnknown},
		},
		{
			name:     "Client Hints platform only",
			ua:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15",
			platform: "\"macOS\"",
			want:     UAInfo{DeviceDesktop, PlatformMacOS, NetworkUnknown},
		},
	} {
		got := ParseUA(tc.ua, tc.mobile, tc.platform)
		if got != tc.want {
			t.Errorf("%s: ParseUA = %+v, 期望 %+v", tc.name, got, tc.want)
		}
	}
}
