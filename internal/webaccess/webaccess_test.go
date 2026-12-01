package webaccess

import "testing"

func TestClassifyUA(t *testing.T) {
	cases := []struct {
		ua                         string
		device, os, software, kind string
		label                      string
	}{
		// Browsers
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			"iPhone", "iOS 18", "Safari", KindBrowser, "iPhone · Safari"},
		{"Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1",
			"iPad", "iPadOS 17", "Chrome", KindBrowser, "iPad · Chrome"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
			"Windows PC", "Windows", "Edge", KindBrowser, "Windows PC · Edge"},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			"Windows PC", "Windows", "Chrome", KindBrowser, "Windows PC · Chrome"},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0",
			"Mac", "macOS", "Firefox", KindBrowser, "Mac · Firefox"},
		{"Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.39 Mobile Safari/537.36",
			"Android phone", "Android 15", "Chrome", KindBrowser, "Android phone · Chrome"},
		{"Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Safari/537.36",
			"Android tablet", "Android 14", "Samsung Internet", KindBrowser, "Android tablet · Samsung Internet"},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
			"Linux PC", "Linux", "Firefox", KindBrowser, "Linux PC · Firefox"},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
			"Chromebook", "ChromeOS", "Chrome", KindBrowser, "Chromebook · Chrome"},

		// Native apps of catalog apps
		{"Immich_Android_1.123.0", "Android device", "Android", "Immich app", KindApp, "Android device · Immich app"},
		{"Immich_iOS_1.123.0", "Apple device", "iOS", "Immich app", KindApp, "Apple device · Immich app"},
		{"Mozilla/5.0 (Android) Nextcloud-android/3.30.2", "Android device", "Android", "Nextcloud app", KindApp, "Android device · Nextcloud app"},
		{"Mozilla/5.0 (iOS) Nextcloud-iOS/5.5.0", "Apple device", "iOS", "Nextcloud app", KindApp, "Apple device · Nextcloud app"},
		{"Mozilla/5.0 (Windows) mirall/3.14.3stable-Win64 (build 20241024) (Nextcloud, windows-10.0.22631 ClientArchitecture: x86_64 OsArchitecture: x86_64)",
			"Windows PC", "Windows", "Nextcloud desktop", KindApp, "Windows PC · Nextcloud desktop"},
		{"Jellyfin-Mobile/2.6.2 (Android 14)", "Android device", "Android 14", "Jellyfin app", KindApp, "Android device · Jellyfin app"},
		{"Swiftfin/1.0 (iOS 18.1)", "Apple device", "iOS 18", "Swiftfin (Jellyfin)", KindApp, "Apple device · Swiftfin (Jellyfin)"},
		{"Mozilla/5.0 (Linux; Android 12; SHIELD Android TV) AppleWebKit/537.36 Jellyfin",
			"Smart TV", "", "Jellyfin app", KindApp, "Smart TV · Jellyfin app"},
		{"Bitwarden_Mobile/2024.11.0 (iOS 18.1; Model iPhone15,2)", "iPhone", "iOS 18", "Bitwarden app", KindApp, "iPhone · Bitwarden app"},
		{"Home Assistant/2024.11 (io.robbie.HomeAssistant; build:2024.1090; iOS 18.1.0)", "Apple device", "iOS 18", "Home Assistant app", KindApp, "Apple device · Home Assistant app"},
		{"MyPhotos/42 CFNetwork/1568.200.51 Darwin/24.1.0", "Apple device", "iOS", "iOS app", KindApp, "Apple device · iOS app"},
		{"okhttp/4.12.0", "", "", "Android app", KindApp, "Android app"},
		{"Dart/3.5 (dart:io)", "", "", "Flutter app", KindApp, "Flutter app"},

		// TVs and consoles
		{"Mozilla/5.0 (SMART-TV; LINUX; Tizen 8.0) AppleWebKit/537.36 (KHTML, like Gecko) 120.0.6099.5/8.0 TV Safari/537.36",
			"Smart TV", "", "Browser", KindBrowser, "Smart TV · Browser"},
		{"Mozilla/5.0 (PlayStation; PlayStation 5/9.00) AppleWebKit/605.1.15 (KHTML, like Gecko)",
			"Game console", "", "Browser", KindBrowser, "Game console · Browser"},

		// Bots and scanners
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "", "", "Googlebot", KindBot, "bot: Googlebot"},
		{"Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)", "", "", "Censys scanner", KindBot, "bot: Censys scanner"},
		{"Expanse, a Palo Alto Networks company, searches across the global IPv4 space", "", "", "Palo Alto Expanse scanner", KindBot, "bot: Palo Alto Expanse scanner"},
		{"Mozilla/5.0 zgrab/0.x", "", "", "zgrab scanner", KindBot, "bot: zgrab scanner"},
		{"SomeNewCrawler/1.0", "", "", "", KindBot, "bot"},
		{"Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.69 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
			"", "", "Googlebot", KindBot, "bot: Googlebot"},

		// Scripts
		{"curl/8.5.0", "Script", "", "curl", KindScript, "Script · curl"},
		{"python-requests/2.32.3", "Script", "", "Python", KindScript, "Script · Python"},
		{"Go-http-client/1.1", "Script", "", "Go program", KindScript, "Script · Go program"},

		// Nothing to go on
		{"", "", "", "", KindUnknown, "unknown"},
		{"-", "", "", "", KindUnknown, "unknown"},
	}
	for _, c := range cases {
		got := ClassifyUA(c.ua)
		if got.Device != c.device || got.OS != c.os || got.Software != c.software || got.Kind != c.kind {
			t.Errorf("ClassifyUA(%q)\n  got  %+v\n  want device=%q os=%q software=%q kind=%q", c.ua, got, c.device, c.os, c.software, c.kind)
			continue
		}
		if l := got.Label(); l != c.label {
			t.Errorf("ClassifyUA(%q).Label() = %q, want %q", c.ua, l, c.label)
		}
	}
}

func TestClassifyNetwork(t *testing.T) {
	cases := []struct {
		asn  uint
		org  string
		tor  bool
		want string
	}{
		{577, "Bell Canada", false, NetISP},
		{812, "Rogers Communications Canada Inc.", false, NetISP},
		{16509, "Amazon.com, Inc.", false, NetHosting},
		{14061, "DigitalOcean, LLC", false, NetHosting},
		{9009, "M247 Europe SRL", false, NetHosting},
		{64512, "Acme Hosting Services", false, NetHosting},
		{64513, "Example Cloud Ltd", false, NetHosting},
		{64514, "Fast VPS Provider", false, NetHosting},
		{21928, "T-Mobile USA, Inc.", false, NetMobile},
		{22394, "Cellco Partnership DBA Verizon Wireless", false, NetMobile},
		{64515, "Freedom Mobile Inc.", false, NetMobile},
		{64516, "Some LTE Carrier", false, NetMobile},
		// Whole-word guards: these names contain the letters, not the words.
		{64517, "Delta Fiber Nederland B.V.", false, NetISP},  // "lte"
		{64518, "Colombia Telecomunicaciones", false, NetISP}, // "colo"
		{64519, "Observer Networks", false, NetISP},           // "server"
		{3320, "Deutsche Telekom AG", true, NetTor},           // Tor list wins over everything
		{0, "", false, NetUnknown},
	}
	for _, c := range cases {
		if got := ClassifyNetwork(c.asn, c.org, c.tor); got != c.want {
			t.Errorf("ClassifyNetwork(%d, %q, %v) = %q, want %q", c.asn, c.org, c.tor, got, c.want)
		}
	}
	if NetLabel(NetMobile) != "Mobile network" || NetLabel(NetUnknown) != "Unknown network" {
		t.Error("NetLabel wording changed")
	}
}
