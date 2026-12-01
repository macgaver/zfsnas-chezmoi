// Package webaccess turns raw Web Proxy request facts into what the access
// report shows a person: which device and software made a request, and what
// kind of network it came from. Everything here is a pure function over
// strings and numbers — no I/O — so it is cheap enough to run on every log
// line and is fully table-tested.
package webaccess

import (
	"regexp"
	"strings"
)

// Client describes the software behind a User-Agent.
type Client struct {
	Device   string `json:"device,omitempty"`   // "iPhone", "Android phone", "Windows PC", "Smart TV"…
	OS       string `json:"os,omitempty"`       // "iOS 18", "Android 15", "Windows", "macOS"…
	Software string `json:"software,omitempty"` // "Safari", "Immich app", "curl", "Googlebot"…
	Kind     string `json:"kind"`               // KindBrowser | KindApp | KindBot | KindScript | KindUnknown
}

const (
	KindBrowser = "browser"
	KindApp     = "app"
	KindBot     = "bot"
	KindScript  = "script"
	KindUnknown = "unknown"
)

// Label is the one-line description shown in the report:
// "iPhone · Immich app", "Windows PC · Chrome", "bot: Googlebot".
func (c Client) Label() string {
	switch {
	case c.Kind == KindBot:
		if c.Software != "" {
			return "bot: " + c.Software
		}
		return "bot"
	case c.Device != "" && c.Software != "":
		return c.Device + " · " + c.Software
	case c.Software != "":
		return c.Software
	case c.Device != "":
		return c.Device
	}
	return "unknown"
}

// A rule matches when the lower-cased UA contains Needle.
type uaRule struct {
	Needle, Name string
}

// Native apps, checked before browsers: their UA often also says "Mozilla"
// or "Safari". Most specific first. Names are what a person recognises.
var appRules = []uaRule{
	{"immich_android", "Immich app"},
	{"immich_ios", "Immich app"},
	{"immich-", "Immich app"},
	{"jellyfin-mobile", "Jellyfin app"},
	{"jellyfin media player", "Jellyfin Media Player"},
	{"jellyfin", "Jellyfin app"},
	{"swiftfin", "Swiftfin (Jellyfin)"},
	{"findroid", "Findroid (Jellyfin)"},
	{"infuse", "Infuse"},
	{"kodi", "Kodi"},
	{"plex", "Plex app"},
	{"nextcloud-android", "Nextcloud app"},
	{"nextcloud-ios", "Nextcloud app"},
	{"mirall", "Nextcloud desktop"},
	{"nextcloud", "Nextcloud app"},
	{"bitwarden", "Bitwarden app"},
	{"home assistant", "Home Assistant app"},
	{"homeassistant", "Home Assistant app"},
	{"audiobookshelf", "Audiobookshelf app"},
	{"paperless", "Paperless app"},
	{"syncthing", "Syncthing"},
	{"davx5", "DAVx⁵"},
	{"microsoft-webdav-miniredir", "Windows WebDAV"},
	{"rclone", "rclone"},
	{"dalvik", "Android app"},
	{"okhttp", "Android app"},
	{"dart/", "Flutter app"},
	{"cfnetwork", "iOS app"},
}

// Crawlers and scanners. A UA saying "bot"/"crawl"/"spider" is a bot even
// when not listed; these give it a name.
var botRules = []uaRule{
	{"googlebot", "Googlebot"},
	{"bingbot", "Bingbot"},
	{"applebot", "Applebot"},
	{"duckduckbot", "DuckDuckBot"},
	{"yandexbot", "YandexBot"},
	{"baiduspider", "Baiduspider"},
	{"facebookexternalhit", "Facebook link preview"},
	{"twitterbot", "X link preview"},
	{"slackbot", "Slack link preview"},
	{"discordbot", "Discord link preview"},
	{"whatsapp", "WhatsApp link preview"},
	{"telegrambot", "Telegram link preview"},
	{"censysinspect", "Censys scanner"},
	{"censys", "Censys scanner"},
	{"expanse", "Palo Alto Expanse scanner"},
	{"internet-measurement", "Internet measurement scanner"},
	{"zgrab", "zgrab scanner"},
	{"masscan", "masscan scanner"},
	{"nmap", "Nmap scanner"},
	{"nuclei", "Nuclei scanner"},
	{"l9explore", "LeakIX scanner"},
	{"leakix", "LeakIX scanner"},
	{"shodan", "Shodan scanner"},
	{"semrush", "SEMrush bot"},
	{"ahrefs", "Ahrefs bot"},
	{"gptbot", "GPTBot"},
	{"claudebot", "ClaudeBot"},
	{"uptimerobot", "UptimeRobot"},
	{"uptime-kuma", "Uptime Kuma"},
}

var botWords = []string{"bot", "crawl", "spider", "scan", "slurp"}

// Command-line tools and libraries.
var scriptRules = []uaRule{
	{"curl/", "curl"},
	{"wget", "Wget"},
	{"python-requests", "Python"},
	{"python-urllib", "Python"},
	{"aiohttp", "Python"},
	{"python-httpx", "Python"},
	{"go-http-client", "Go program"},
	{"java/", "Java program"},
	{"apache-httpclient", "Java program"},
	{"libwww-perl", "Perl script"},
	{"node-fetch", "Node.js program"},
	{"axios", "Node.js program"},
	{"powershell", "PowerShell"},
	{"postmanruntime", "Postman"},
	{"insomnia", "Insomnia"},
}

var (
	reIOS     = regexp.MustCompile(`(?:iphone|cpu) os (\d+)`)
	reIOSApp  = regexp.MustCompile(`ios (\d+)`)     // "iOS 18.1" inside app UAs; not "iOS_1.123" (an app version)
	reAndroid = regexp.MustCompile(`android (\d+)`) // "Android 15"; not "Android_1.123"
	reMacOS   = regexp.MustCompile(`mac os x (\d+)`)
)

// ClassifyUA describes a User-Agent string. Unknown or empty input gives
// Kind "unknown" (an empty UA is typical of scanners and scripts).
func ClassifyUA(ua string) Client {
	l := strings.ToLower(strings.TrimSpace(ua))
	if l == "" || l == "-" {
		return Client{Kind: KindUnknown}
	}
	c := Client{Kind: KindUnknown}
	c.Device, c.OS = uaDevice(l)

	// A bot's device words are camouflage (Googlebot claims to be an
	// Android phone): report the bot, not the device.
	for _, r := range botRules {
		if strings.Contains(l, r.Needle) {
			return Client{Kind: KindBot, Software: r.Name}
		}
	}
	for _, r := range appRules {
		if strings.Contains(l, r.Needle) {
			c.Kind, c.Software = KindApp, r.Name
			return c
		}
	}
	for _, w := range botWords {
		if strings.Contains(l, w) {
			return Client{Kind: KindBot}
		}
	}
	for _, r := range scriptRules {
		if strings.Contains(l, r.Needle) {
			c.Kind, c.Software = KindScript, r.Name
			if c.Device == "" {
				c.Device = "Script"
			}
			return c
		}
	}
	if b := uaBrowser(l); b != "" {
		c.Kind, c.Software = KindBrowser, b
	}
	return c
}

// uaDevice guesses the device class and OS. TV and console checks come
// before Android/Linux: their UAs also mention those.
func uaDevice(l string) (device, os string) {
	switch {
	case containsAny(l, "smart-tv", "smarttv", "tizen", "web0s", "webos", "netcast", "roku", "crkey", "bravia", "android tv", "aftb", "aftm", "afts", "aftt", "shield android tv", "appletv", "tvos", "hbbtv"):
		device = "Smart TV"
	case containsAny(l, "playstation", "xbox", "nintendo"):
		device = "Game console"
	case strings.Contains(l, "ipad"):
		device = "iPad"
	case strings.Contains(l, "iphone"):
		device = "iPhone"
	case strings.Contains(l, "android"):
		// Browsers say " Mobile" on phones and leave it out on tablets; an
		// app's own UA usually says neither.
		switch {
		case strings.Contains(l, " mobile"):
			device = "Android phone"
		case strings.Contains(l, "mozilla/5.0 (linux; android"):
			device = "Android tablet"
		default:
			device = "Android device"
		}
	case strings.Contains(l, "; cros "):
		device = "Chromebook"
	case strings.Contains(l, "windows"):
		device = "Windows PC"
	case strings.Contains(l, "macintosh") || strings.Contains(l, "mac os x"):
		device = "Mac"
	case containsAny(l, "(ios", " ios ", "ios/", "_ios", "-ios", "darwin"):
		device = "Apple device"
	case strings.Contains(l, "linux") || strings.Contains(l, "x11"):
		device = "Linux PC"
	}

	switch device {
	case "iPhone", "iPad", "Apple device":
		os = "iOS"
		if m := reIOS.FindStringSubmatch(l); m != nil {
			os = "iOS " + m[1]
		} else if m := reIOSApp.FindStringSubmatch(l); m != nil {
			os = "iOS " + m[1]
		}
		if device == "iPad" {
			os = strings.Replace(os, "iOS", "iPadOS", 1)
		}
	case "Android phone", "Android tablet", "Android device":
		os = "Android"
		if m := reAndroid.FindStringSubmatch(l); m != nil {
			os = "Android " + m[1]
		}
	case "Windows PC":
		os = "Windows"
	case "Mac":
		os = "macOS"
		if m := reMacOS.FindStringSubmatch(l); m != nil && m[1] != "10" {
			os = "macOS " + m[1]
		}
	case "Chromebook":
		os = "ChromeOS"
	case "Linux PC":
		os = "Linux"
	}
	return device, os
}

// uaBrowser names the browser; order matters (Edge and Opera also say Chrome,
// Chrome also says Safari).
func uaBrowser(l string) string {
	switch {
	case strings.Contains(l, "edg/") || strings.Contains(l, "edga/") || strings.Contains(l, "edgios/"):
		return "Edge"
	case strings.Contains(l, "opr/") || strings.Contains(l, "opera"):
		return "Opera"
	case strings.Contains(l, "samsungbrowser"):
		return "Samsung Internet"
	case strings.Contains(l, "vivaldi"):
		return "Vivaldi"
	case strings.Contains(l, "firefox/") || strings.Contains(l, "fxios/"):
		return "Firefox"
	case strings.Contains(l, "crios/") || strings.Contains(l, "chrome/") || strings.Contains(l, "chromium/"):
		return "Chrome"
	case strings.Contains(l, "safari/") && strings.Contains(l, "version/"):
		return "Safari"
	case strings.Contains(l, "mozilla/"):
		return "Browser"
	}
	return ""
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
