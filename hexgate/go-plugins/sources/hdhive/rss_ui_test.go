package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sampleMostUnlockedRSS = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>站内最多解锁</title>
    <link>https://re0.me/api/public/rss/site-most-unlocked?website=115&amp;media_type=movie</link>
    <description>HDHive 站内资源 RSS</description>
    <language>zh-CN</language>
    <lastBuildDate>Mon, 21 Dec 2026 10:30:16 +0000</lastBuildDate>
    <item>
      <title>#1 给阿嬷的情书 (2026)</title>
      <link>https://re0.me/resource/c37dfe97530d4587878638ee5c37191a</link>
      <guid isPermaLink="false">resource:c37dfe97530d4587878638ee5c37191a</guid>
      <description>网盘：115；已解锁：532；资源链接需登录 HDHive 后查看。</description>
      <pubDate>Wed, 30 Sep 2026 03:28:52 +0000</pubDate>
    </item>
    <item>
      <title>#2 蜘蛛侠：崭新之日 (2026)</title>
      <link>https://re0.me/resource/b8ed6f8c1864445999803305796ea6ec</link>
      <guid isPermaLink="false">resource:b8ed6f8c1864445999803305796ea6ec</guid>
      <description>网盘：115；已解锁：422；资源链接需登录 HDHive 后查看。</description>
      <pubDate>Thu, 08 Oct 2026 05:16:51 +0000</pubDate>
    </item>
  </channel>
</rss>`

func TestReadUIAssetAndManifestUIEntry(t *testing.T) {
	p := &HdhivePlugin{}
	m := p.Manifest()
	if !m.HasUIEntry() || m.UIEntry == nil {
		t.Fatalf("expected Manifest().UIEntry to be enabled")
	}
	if m.UIEntry.EntryPath != "index.html" {
		t.Fatalf("unexpected EntryPath: %q", m.UIEntry.EntryPath)
	}
	if m.Version != "0.4.3" {
		t.Fatalf("unexpected Version: %q", m.Version)
	}

	asset, err := p.ReadUIAsset(context.Background(), "")
	if err != nil {
		t.Fatalf("ReadUIAsset(default) failed: %v", err)
	}
	if !strings.Contains(asset.ContentType, "text/html") {
		t.Fatalf("unexpected content-type: %q", asset.ContentType)
	}
	body := string(asset.Data)
	if !strings.Contains(body, "hexgate-plugin-bridge") || !strings.Contains(body, "rss_feed") || !strings.Contains(body, "<dialog") {
		t.Fatalf("embedded index.html missing expected bridge/rss/dialog markers")
	}

	if _, err := p.ReadUIAsset(context.Background(), "../main.go"); err == nil {
		t.Fatalf("expected path traversal error")
	}
	if _, err := p.ReadUIAsset(context.Background(), "missing.js"); err == nil {
		t.Fatalf("expected not found error for missing asset")
	}
}

func TestParseHDHiveRSSXML(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 40, 0, 0, time.UTC)
	res, err := parseHDHiveRSSXML([]byte(sampleMostUnlockedRSS), rssFeedMostUnlocked, "https://re0.me/api/public/rss/site-most-unlocked", "115", "movie", now)
	if err != nil {
		t.Fatalf("parseHDHiveRSSXML failed: %v", err)
	}
	if res.Title != "站内最多解锁" || len(res.Items) != 2 {
		t.Fatalf("unexpected result: title=%q len=%d", res.Title, len(res.Items))
	}
	first := res.Items[0]
	if first.Rank != 1 || first.Title != "给阿嬷的情书" || first.Year != 2026 {
		t.Fatalf("unexpected first item title/rank/year: %+v", first)
	}
	if first.Slug != "c37dfe97530d4587878638ee5c37191a" || first.Website != "115" || first.UnlockCount != 532 {
		t.Fatalf("unexpected first item meta: %+v", first)
	}
	if first.PubDateISO != "2026-09-30T03:28:52Z" {
		t.Fatalf("unexpected pub_date_iso: %q", first.PubDateISO)
	}
}

func TestRSSFeedActionCacheAndLocalUnlocked(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/api/public/rss/site-most-unlocked" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("website") != "115" || r.URL.Query().Get("media_type") != "movie" {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
		_, _ = w.Write([]byte(sampleMostUnlockedRSS))
	}))
	defer srv.Close()

	store := newStateStore("", "rss-test")
	store.SaveUnlocked(UnlockedResourceRecord{
		Slug:       "c37dfe97530d4587878638ee5c37191a",
		Title:      "给阿嬷的情书",
		Website:    "115",
		URL:        "https://115cdn.com/s/test115",
		AccessCode: "ab12",
		FullURL:    "https://115cdn.com/s/test115?password=ab12",
		UnlockedAt: time.Now().Unix(),
	}, time.Now())

	cli := newRE0Client(re0ClientOptions{
		Mode:        channelNextEmby,
		BaseURL:     srv.URL,
		SiteBaseURL: srv.URL,
		HTTPClient:  srv.Client(),
		Store:       store,
	})
	inst := &hdhiveInstance{
		client:         cli,
		store:          store,
		knownResources: make(map[string]hdhResource),
		rssCache:       make(map[string]*rssCacheEntry),
	}

	resp, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{
		"feed":       "site-most-unlocked",
		"website":    "115",
		"media_type": "movie",
	})
	if err != nil {
		t.Fatalf("rss_feed failed: %v", err)
	}
	if !resp.OK || resp.Data["cached"] != false || resp.Data["count"] != 2 {
		t.Fatalf("unexpected rss_feed response: %+v", resp)
	}
	items, ok := resp.Data["items"].([]rssFeedItem)
	if !ok || len(items) != 2 {
		t.Fatalf("expected 2 rssFeedItems, got %T", resp.Data["items"])
	}
	if !items[0].LocalUnlocked || items[1].LocalUnlocked {
		t.Fatalf("local_unlocked mismatch: first=%v second=%v", items[0].LocalUnlocked, items[1].LocalUnlocked)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit, got %d", hits.Load())
	}

	// Second call should hit memory cache
	resp2, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{
		"feed":       "site-most-unlocked",
		"website":    "115",
		"media_type": "movie",
	})
	if err != nil {
		t.Fatalf("cached rss_feed failed: %v", err)
	}
	if resp2.Data["cached"] != true || hits.Load() != 1 {
		t.Fatalf("expected cache hit (cached=%v hits=%d)", resp2.Data["cached"], hits.Load())
	}

	// Force refresh bypasses cache
	resp3, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{
		"feed":       "site-most-unlocked",
		"website":    "115",
		"media_type": "movie",
		"force":      true,
	})
	if err != nil {
		t.Fatalf("forced rss_feed failed: %v", err)
	}
	if resp3.Data["cached"] != false || hits.Load() != 2 {
		t.Fatalf("expected forced refresh (cached=%v hits=%d)", resp3.Data["cached"], hits.Load())
	}

	// Invalid parameters rejected
	if _, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{"feed": "evil/../../x"}); err == nil {
		t.Fatalf("expected invalid feed error")
	}
	if _, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{"website": "badnet"}); err == nil {
		t.Fatalf("expected invalid website error")
	}
	if _, err := inst.ExecuteAction(context.Background(), "rss_feed", map[string]any{"media_type": "music"}); err == nil {
		t.Fatalf("expected invalid media_type error")
	}
}

func TestQuoteAndUnlockShareActions(t *testing.T) {
	const targetSlug = "b8ed6f8c1864445999803305796ea6ec"
	var unlockCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/open/shares/"+targetSlug:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"slug":                 targetSlug,
					"title":                "蜘蛛侠：崭新之日 4K REMUX",
					"website":              "115",
					"share_size":           "42.5GB",
					"video_resolution":     []string{"2160P"},
					"source":               []string{"REMUX"},
					"subtitle_language":    []string{"简繁中字"},
					"remark":               "杜比视界",
					"tmdb_id":              99999,
					"media_type":           "movie",
					"unlock_points":        10,
					"actual_unlock_points": 5,
					"is_free_for_user":     false,
					"is_unlocked":          false,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/open/resources/unlock":
			unlockCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"url":         "https://115cdn.com/s/unlocked999",
					"access_code": "zz88",
					"full_url":    "https://115cdn.com/s/unlocked999?password=zz88",
					"cost_points": 5,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := newStateStore(t.TempDir(), "unlock-action-test")
	cli := newRE0Client(re0ClientOptions{
		Mode:        channelNextEmby,
		BaseURL:     srv.URL,
		SiteBaseURL: srv.URL,
		HTTPClient:  srv.Client(),
		Store:       store,
		Creds: ChannelCredentials{
			Channel:     string(channelNextEmby),
			AccessToken: "tok_test",
			APIKey:      "k_test",
		},
	})
	inst := &hdhiveInstance{
		client:           cli,
		store:            store,
		maxUnlocksPerMin: 5,
		minUnlockGap:     0,
		knownResources:   make(map[string]hdhResource),
		rssCache:         make(map[string]*rssCacheEntry),
	}

	// 1. Quote share returns enriched metadata
	qResp, err := inst.ExecuteAction(context.Background(), "quote_share", map[string]any{"slug": targetSlug})
	if err != nil {
		t.Fatalf("quote_share failed: %v", err)
	}
	if qResp.Data["actual_unlock_points"] != 5 || qResp.Data["share_size"] != "42.5GB" || qResp.Data["tmdb_id"] != 99999 {
		t.Fatalf("unexpected quote_share data: %+v", qResp.Data)
	}

	// 2. Unlock share invokes upstream once and caches locally
	uResp, err := inst.ExecuteAction(context.Background(), "unlock_share", map[string]any{"slug": targetSlug})
	if err != nil {
		t.Fatalf("unlock_share failed: %v", err)
	}
	if uResp.Data["url"] != "https://115cdn.com/s/unlocked999?password=zz88" || uResp.Data["receive_code"] != "zz88" || uResp.Data["cost_points"] != 5 {
		t.Fatalf("unexpected unlock_share data: %+v", uResp.Data)
	}
	if unlockCalls.Load() != 1 {
		t.Fatalf("expected 1 unlock call, got %d", unlockCalls.Load())
	}

	// 3. Second unlock hits local cache (0 points, no upstream call)
	uResp2, err := inst.ExecuteAction(context.Background(), "unlock_share", map[string]any{"slug": targetSlug})
	if err != nil {
		t.Fatalf("second unlock_share failed: %v", err)
	}
	if uResp2.Data["already_unlocked"] != true || uResp2.Data["cost_points"] != 0 || unlockCalls.Load() != 1 {
		t.Fatalf("expected cached 0-point unlock, got %+v (calls=%d)", uResp2.Data, unlockCalls.Load())
	}

	// 4. Subsequent quote_share reflects local_unlocked=true
	qResp2, err := inst.ExecuteAction(context.Background(), "quote_share", map[string]any{"slug": targetSlug})
	if err != nil {
		t.Fatalf("second quote_share failed: %v", err)
	}
	if qResp2.Data["local_unlocked"] != true || qResp2.Data["is_unlocked"] != true {
		t.Fatalf("expected local_unlocked=true after unlock, got %+v", qResp2.Data)
	}
}
