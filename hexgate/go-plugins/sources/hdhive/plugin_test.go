package main

import (
	"encoding/json"
	"testing"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

func vfspluginSourceSearchReqForTest() vfsplugin.SourceSearchRequest {
	return vfsplugin.SourceSearchRequest{TMDBID: 550, Kind: "tv", Season: 1}
}

func TestParseExternalID(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"hdhive:c37dfe97530d4587878638ee5c37191a", "c37dfe97530d4587878638ee5c37191a", true},
		{"c37dfe97530d4587878638ee5c37191a", "c37dfe97530d4587878638ee5c37191a", true},
		{"https://re0.me/resource/c37dfe97530d4587878638ee5c37191a", "c37dfe97530d4587878638ee5c37191a", true},
		{"", "", false},
		{"hdhive:", "", false},
		{"bad slug", "", false},
	}
	for _, tc := range cases {
		got, ok := parseExternalID(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseExternalID(%q) = (%q,%v), want (%q,%v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseSizeBytes(t *testing.T) {
	if got := parseSizeBytes("26.97GB"); got != 26_970_000_000 {
		t.Errorf("26.97GB -> %d", got)
	}
	if got := parseSizeBytes("1.5 TB"); got != 1_500_000_000_000 {
		t.Errorf("1.5 TB -> %d", got)
	}
	if got := parseSizeBytes("512MB"); got != 512_000_000 {
		t.Errorf("512MB -> %d", got)
	}
	if got := parseSizeBytes("2 GiB"); got != 2*(1<<30) {
		t.Errorf("2 GiB -> %d", got)
	}
	if got := parseSizeBytes(""); got != 0 {
		t.Errorf("empty -> %d", got)
	}
	// D1 无单位规则：(0, 10000] 视为 GB，整数 >= 1 MiB 视为字节，(10000, 1 MiB) 返回 0
	if got := parseSizeBytes("53"); got != 53_000_000_000 {
		t.Errorf("53 -> %d", got)
	}
	if got := parseSizeBytes("2097152"); got != 2_097_152 {
		t.Errorf("2097152 -> %d", got)
	}
	if got := parseSizeBytes("50000"); got != 0 {
		t.Errorf("50000 -> %d", got)
	}
}

func TestParseSeasonEpisode(t *testing.T) {
	cases := []struct {
		title string
		s, e  int
	}{
		{"某剧 S01E05 1080P", 1, 5},
		{"某剧 S02E01-E12", 2, 1},
		{"某剧 第3季 全24集", 3, 0},
		{"某剧 第1-12集", 0, 1},
		{"电影 2024 4K", 0, 0},
	}
	for _, tc := range cases {
		s, e := parseSeasonEpisode(tc.title)
		if s != tc.s || e != tc.e {
			t.Errorf("parseSeasonEpisode(%q) = (%d,%d), want (%d,%d)", tc.title, s, e, tc.s, tc.e)
		}
	}
}

func TestParseResourceMapAndBuildItem(t *testing.T) {
	raw := map[string]any{
		"slug":                     "abc123",
		"title":                    "搏击俱乐部 S01E01 4K",
		"website":                  "115",
		"url":                      "https://115cdn.com/s/xxxx",
		"access_code":              "pwd1",
		"unlock_points":            5,
		"is_unlocked":              false,
		"share_size":               "26.97GB",
		"video_resolution":         []any{"4K", "1080P"},
		"source":                   []any{"WEB-DL"},
		"subtitle_language":        []any{"简中", "英语"},
		"remark":                   "内嵌中字",
		"unlocked_users_count":     123,
		"tmdb_id":                  550,
		"media_type":               "tv",
		"user":                     map[string]any{"nickname": "alice"},
		"resource_validate_status": "valid",
	}
	r := parseResourceMap(raw)
	if r.Slug != "abc123" || r.Website != "115" || r.UnlockPoints != 5 || r.IsUnlocked {
		t.Fatalf("unexpected parse result: %+v", r)
	}
	if r.Publisher != "alice" || r.UnlockedUsersCount != 123 {
		t.Fatalf("publisher/count mismatch: %+v", r)
	}
	if len(r.VideoResolution) != 2 || r.VideoResolution[0] != "4K" {
		t.Fatalf("resolution mismatch: %+v", r.VideoResolution)
	}

	store := newStateStore("", "unit")
	inst := &hdhiveInstance{
		client:         newSymediaProxyClient(defaultBaseURL, defaultSymediaProxySecret, "1", "k", defaultUserAgent, nil, store, 0),
		store:          store,
		includeOffline: true,
		knownResources: map[string]hdhResource{},
	}
	item := inst.buildResourceItem(r, vfspluginSourceSearchReqForTest(), "tv")
	if item.ExternalID != "hdhive:abc123" {
		t.Fatalf("external id: %s", item.ExternalID)
	}
	if item.SourceKind != "cloud_share" || item.Provider != "115" {
		t.Fatalf("kind/provider: %s/%s", item.SourceKind, item.Provider)
	}
	if item.Season != 1 || item.Episode != 1 {
		t.Fatalf("season/episode: %d/%d", item.Season, item.Episode)
	}
	if !item.RequiresUnlock || item.UnlockCost != 5 || item.Unlocked {
		t.Fatalf("unlock flags wrong: %+v", item)
	}
	if item.SizeBytes != 26_970_000_000 {
		t.Fatalf("size bytes: %d", item.SizeBytes)
	}
	if item.TMDBID != 550 {
		t.Fatalf("tmdb: %d", item.TMDBID)
	}
	if item.DownloadURL != "" {
		t.Fatalf("locked item should not expose download url, got %q", item.DownloadURL)
	}
}

func TestParseResourceListPayloadShapes(t *testing.T) {
	// 1) data 直接是数组
	raw := json.RawMessage(`[{"slug":"a","title":"A"},{"slug":"b","title":"B"}]`)
	items, total := parseResourceListPayload(raw)
	if len(items) != 2 || total != 2 {
		t.Fatalf("array shape failed: %d %d", len(items), total)
	}
	// 2) {list:[...], total: n}
	raw = json.RawMessage(`{"list":[{"slug":"a"}],"total":99}`)
	items, total = parseResourceListPayload(raw)
	if len(items) != 1 || total != 99 {
		t.Fatalf("list shape failed: %d %d", len(items), total)
	}
	// 3) {items:[...]}
	raw = json.RawMessage(`{"items":[{"slug":"c"}]}`)
	items, total = parseResourceListPayload(raw)
	if len(items) != 1 || items[0].Slug != "c" || total != 1 {
		t.Fatalf("items shape failed: %+v %d", items, total)
	}
	// 4) {resources:[...]}
	raw = json.RawMessage(`{"resources":[{"slug":"d"}]}`)
	items, _ = parseResourceListPayload(raw)
	if len(items) != 1 || items[0].Slug != "d" {
		t.Fatalf("resources shape failed")
	}
	// 5) null
	if items, total := parseResourceListPayload(json.RawMessage("null")); len(items) != 0 || total != 0 {
		t.Fatalf("null shape failed")
	}
}

func TestProviderAndKindMapping(t *testing.T) {
	if providerForWebsite("115") != "115" || providerForWebsite("aliPan") != "aliyun" ||
		providerForWebsite("189") != "cloud189" || providerForWebsite("guangYa") != "guangyapan" {
		t.Fatalf("provider mapping wrong")
	}
	if sourceKindForWebsite("ed2k") != "ed2k" || sourceKindForWebsite("magnet") != "magnet" ||
		sourceKindForWebsite("quark") != "cloud_share" || sourceKindForWebsite("") != "" {
		t.Fatalf("source kind mapping wrong")
	}
	if normalizeMediaType("TV") != "tv" || normalizeMediaType("movie") != "movie" || normalizeMediaType("") != "movie" {
		t.Fatalf("media type normalize wrong")
	}
}

func TestBuildPayloadResponseMagnet(t *testing.T) {
	resp := buildPayloadResponse("magnet:?xt=urn:btih:ABCDEF0123456789ABCDEF0123456789ABCDEF01&dn=x", "", 0, false)
	if resp.Kind != "magnet" || resp.InfoHash == "" {
		t.Fatalf("magnet payload wrong: %+v", resp)
	}
	resp2 := buildPayloadResponse("https://115cdn.com/s/abc", "xy12", 3, true)
	if resp2.Kind != "link" || resp2.URL != "https://115cdn.com/s/abc" || resp2.ReceiveCode != "xy12" || resp2.CostPoints != 3 || !resp2.AlreadyUnlocked {
		t.Fatalf("link payload wrong: %+v", resp2)
	}
}

func TestComposeFullURL(t *testing.T) {
	got := composeFullURL("https://115cdn.com/s/abc", "xy12", "115")
	if got != "https://115cdn.com/s/abc?password=xy12" {
		t.Fatalf("115 full url wrong: %s", got)
	}
	got2 := composeFullURL("https://pan.quark.cn/s/abc", "xy12", "quark")
	if got2 != "https://pan.quark.cn/s/abc?pwd=xy12" {
		t.Fatalf("quark full url wrong: %s", got2)
	}
	if composeFullURL("https://115cdn.com/s/abc?password=z", "xy12", "115") != "https://115cdn.com/s/abc?password=z" {
		t.Fatalf("should not double-append password")
	}
}
