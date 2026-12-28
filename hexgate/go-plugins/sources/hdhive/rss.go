package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

const (
	rssFeedMostUnlocked  = "site-most-unlocked"
	rssFeedRecentUpdated = "site-recent-updated"
	rssCacheTTL          = 5 * time.Minute
	maxRSSBodyBytes      = 2 << 20
)

var allowedRSSWebsites = map[string]string{
	"all":     "all",
	"115":     "115",
	"123":     "123",
	"alipan":  "aliPan",
	"quark":   "quark",
	"baidu":   "baiDu",
	"xunlei":  "xunLei",
	"139":     "139",
	"189":     "189",
	"guangya": "guangYa",
	"pikpak":  "pikPak",
	"uc":      "uc",
	"magnet":  "magnet",
	"ed2k":    "ed2k",
	"unknown": "unknown",
}

var (
	reRSSRankPrefix = regexp.MustCompile(`^#(\d+)\s+`)
	reRSSYearSuffix = regexp.MustCompile(`\s*\(((?:19|20)\d{2})\)\s*$`)
	reRSSWebsite    = regexp.MustCompile(`网盘[：:]\s*([^\s；;，,]+)`)
	reRSSUnlocks    = regexp.MustCompile(`已解锁[：:]\s*(\d+)`)
)

type rssDocument struct {
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title         string       `xml:"title"`
	Link          string       `xml:"link"`
	Description   string       `xml:"description"`
	LastBuildDate string       `xml:"lastBuildDate"`
	Items         []rssXMLItem `xml:"item"`
}

type rssXMLItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	Description string `xml:"description"`
	PubDate     string `xml:"pubDate"`
}

type rssFeedItem struct {
	Rank          int    `json:"rank,omitempty"`
	RawTitle      string `json:"raw_title"`
	Title         string `json:"title"`
	Year          int    `json:"year,omitempty"`
	Slug          string `json:"slug"`
	DetailURL     string `json:"detail_url"`
	Website       string `json:"website,omitempty"`
	UnlockCount   int    `json:"unlock_count"`
	PubDate       string `json:"pub_date,omitempty"`
	PubDateISO    string `json:"pub_date_iso,omitempty"`
	Description   string `json:"description,omitempty"`
	MediaType     string `json:"media_type,omitempty"`
	LocalUnlocked bool   `json:"local_unlocked"`
}

type rssFeedResult struct {
	Feed          string        `json:"feed"`
	Title         string        `json:"title"`
	Description   string        `json:"description,omitempty"`
	FeedURL       string        `json:"feed_url"`
	LastBuildDate string        `json:"last_build_date,omitempty"`
	Website       string        `json:"website"`
	MediaType     string        `json:"media_type,omitempty"`
	FetchedAt     string        `json:"fetched_at"`
	Items         []rssFeedItem `json:"items"`
}

type rssCacheEntry struct {
	result    *rssFeedResult
	fetchedAt time.Time
}

func normalizeRSSFeedKey(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", rssFeedMostUnlocked, "most_unlocked", "most-unlocked", "hot":
		return rssFeedMostUnlocked, nil
	case rssFeedRecentUpdated, "recent_updated", "recent-updated", "latest", "recent":
		return rssFeedRecentUpdated, nil
	default:
		return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的影巢官方 RSS 榜单类型: %q（可选 site-most-unlocked / site-recent-updated）", raw)
	}
}

func normalizeRSSWebsite(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "115", nil
	}
	if canonical, ok := allowedRSSWebsites[strings.ToLower(s)]; ok {
		return canonical, nil
	}
	return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的网盘筛选参数 website=%q", raw)
}

func normalizeRSSMediaType(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "all":
		return "", nil
	case "movie", "film":
		return "movie", nil
	case "tv", "series", "show":
		return "tv", nil
	default:
		return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的影视类型筛选参数 media_type=%q（可选留空 / movie / tv）", raw)
	}
}

func parseRSSDateISO(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func extractRSSSlug(guid, link string) string {
	g := strings.TrimSpace(guid)
	if strings.HasPrefix(strings.ToLower(g), "resource:") {
		if slug, ok := parseExternalID(g[len("resource:"):]); ok {
			return slug
		}
	}
	if slug, ok := parseExternalID(link); ok {
		return slug
	}
	return ""
}

func parseRSSItemTitle(raw string) (rank int, title string, year int) {
	s := strings.TrimSpace(raw)
	if m := reRSSRankPrefix.FindStringSubmatch(s); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n > 0 {
			rank = n
		}
		s = strings.TrimSpace(s[len(m[0]):])
	}
	if m := reRSSYearSuffix.FindStringSubmatch(s); len(m) == 2 {
		if y, err := strconv.Atoi(m[1]); err == nil && y >= 1900 && y <= 2100 {
			year = y
		}
		s = strings.TrimSpace(s[:len(s)-len(m[0])])
	}
	if s == "" {
		s = strings.TrimSpace(raw)
	}
	return rank, s, year
}

func parseRSSDescriptionMeta(desc string) (website string, unlockCount int) {
	if m := reRSSWebsite.FindStringSubmatch(desc); len(m) == 2 {
		website = strings.TrimSpace(m[1])
	}
	if m := reRSSUnlocks.FindStringSubmatch(desc); len(m) == 2 {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= 0 {
			unlockCount = n
		}
	}
	return website, unlockCount
}

func parseHDHiveRSSXML(data []byte, feedKey, feedURL, websiteFilter, mediaType string, now time.Time) (*rssFeedResult, error) {
	var doc rssDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "解析影巢官方 RSS XML 失败: %v", err)
	}
	ch := doc.Channel
	title := strings.TrimSpace(ch.Title)
	if title == "" {
		if feedKey == rssFeedRecentUpdated {
			title = "站内最近更新"
		} else {
			title = "站内最多解锁"
		}
	}
	items := make([]rssFeedItem, 0, len(ch.Items))
	for idx, raw := range ch.Items {
		rank, cleanTitle, year := parseRSSItemTitle(raw.Title)
		if rank == 0 && feedKey == rssFeedMostUnlocked {
			rank = idx + 1
		}
		slug := extractRSSSlug(raw.GUID, raw.Link)
		desc := strings.TrimSpace(raw.Description)
		itemWebsite, unlocks := parseRSSDescriptionMeta(desc)
		if itemWebsite == "" && websiteFilter != "" && websiteFilter != "all" {
			itemWebsite = websiteFilter
		}
		items = append(items, rssFeedItem{
			Rank:        rank,
			RawTitle:    strings.TrimSpace(raw.Title),
			Title:       cleanTitle,
			Year:        year,
			Slug:        slug,
			DetailURL:   strings.TrimSpace(raw.Link),
			Website:     itemWebsite,
			UnlockCount: unlocks,
			PubDate:     strings.TrimSpace(raw.PubDate),
			PubDateISO:  parseRSSDateISO(raw.PubDate),
			Description: desc,
			MediaType:   mediaType,
		})
	}
	return &rssFeedResult{
		Feed:          feedKey,
		Title:         title,
		Description:   strings.TrimSpace(ch.Description),
		FeedURL:       firstNonEmptyString(strings.TrimSpace(ch.Link), feedURL),
		LastBuildDate: firstNonEmptyString(parseRSSDateISO(ch.LastBuildDate), strings.TrimSpace(ch.LastBuildDate)),
		Website:       websiteFilter,
		MediaType:     mediaType,
		FetchedAt:     now.UTC().Format(time.RFC3339),
		Items:         items,
	}, nil
}

func (i *hdhiveInstance) fetchOfficialRSS(ctx context.Context, rawFeed, rawWebsite, rawMediaType string, force bool) (*rssFeedResult, bool, error) {
	feedKey, err := normalizeRSSFeedKey(rawFeed)
	if err != nil {
		return nil, false, err
	}
	website, err := normalizeRSSWebsite(rawWebsite)
	if err != nil {
		return nil, false, err
	}
	mediaType, err := normalizeRSSMediaType(rawMediaType)
	if err != nil {
		return nil, false, err
	}

	now := time.Now()
	if i.client != nil {
		now = i.client.now()
	}
	cacheKey := feedKey + "|" + website + "|" + mediaType

	if !force {
		i.rssMu.RLock()
		ent, ok := i.rssCache[cacheKey]
		i.rssMu.RUnlock()
		if ok && ent != nil && ent.result != nil && now.Sub(ent.fetchedAt) < rssCacheTTL {
			cloned := i.cloneRSSResultWithLocalState(ent.result)
			return cloned, true, nil
		}
	}

	siteBase := defaultBaseURL
	var httpCli *http.Client
	ua := defaultUserAgent
	if i.client != nil {
		siteBase = i.client.baseURLString()
		httpCli = i.client.httpClient
		if strings.TrimSpace(i.client.userAgent) != "" {
			ua = i.client.userAgent
		}
	}
	if httpCli == nil {
		httpCli = &http.Client{Timeout: 20 * time.Second}
	}

	q := neturl.Values{}
	if website != "" {
		q.Set("website", website)
	}
	if mediaType != "" {
		q.Set("media_type", mediaType)
	}
	feedURL := strings.TrimRight(siteBase, "/") + "/api/public/rss/" + feedKey
	if enc := q.Encode(); enc != "" {
		feedURL += "?" + enc
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		return nil, false, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "构造影巢 RSS 请求失败: %v", err)
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8")

	resp, err := httpCli.Do(req)
	if err != nil {
		return nil, false, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "请求影巢官方 RSS 失败: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRSSBodyBytes))
	if err != nil {
		return nil, false, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "读取影巢官方 RSS 响应失败: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		snippet := strings.TrimSpace(string(body))
		if len(snippet) > 200 {
			snippet = snippet[:200] + "…"
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			return nil, false, vfsplugin.NewError(vfsplugin.ErrCodeRateLimited, "影巢官方 RSS 触发限流（HTTP 429）: %s", snippet)
		}
		return nil, false, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "影巢官方 RSS 返回 HTTP %d: %s", resp.StatusCode, snippet)
	}

	parsed, err := parseHDHiveRSSXML(body, feedKey, feedURL, website, mediaType, now)
	if err != nil {
		return nil, false, err
	}

	i.rssMu.Lock()
	if i.rssCache == nil {
		i.rssCache = make(map[string]*rssCacheEntry)
	}
	i.rssCache[cacheKey] = &rssCacheEntry{
		result:    parsed,
		fetchedAt: now,
	}
	i.rssMu.Unlock()

	return i.cloneRSSResultWithLocalState(parsed), false, nil
}

func (i *hdhiveInstance) cloneRSSResultWithLocalState(src *rssFeedResult) *rssFeedResult {
	if src == nil {
		return nil
	}
	cp := *src
	cp.Items = make([]rssFeedItem, len(src.Items))
	for idx, it := range src.Items {
		if it.Slug != "" && i.store != nil {
			if _, ok := i.store.GetUnlocked(it.Slug); ok {
				it.LocalUnlocked = true
			}
		}
		cp.Items[idx] = it
	}
	return &cp
}

func formatRSSFeedSummary(res *rssFeedResult) string {
	if res == nil {
		return "未获取到 RSS 条目"
	}
	parts := []string{res.Title}
	if res.Website != "" {
		parts = append(parts, "网盘="+res.Website)
	}
	if res.MediaType != "" {
		parts = append(parts, "类型="+res.MediaType)
	}
	return fmt.Sprintf("已加载 %s（共 %d 条）", strings.Join(parts, " · "), len(res.Items))
}
