package main

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

const (
	externalIDPrefix  = "hdhive:"
	meFreshnessMaxAge = 5 * time.Minute
)

func formatExternalID(slug string) string {
	return externalIDPrefix + strings.TrimSpace(slug)
}

func parseExternalID(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	s = strings.TrimPrefix(s, externalIDPrefix)
	// 兼容 /resource/<slug> 链接形式
	if idx := strings.LastIndex(s, "/resource/"); idx >= 0 {
		s = s[idx+len("/resource/"):]
	}
	s = strings.TrimSpace(strings.Trim(s, "/"))
	if s == "" || strings.ContainsAny(s, " ?#") {
		return "", false
	}
	return s, true
}

func (i *hdhiveInstance) rememberResource(r hdhResource) {
	if r.Slug == "" {
		return
	}
	i.knownMu.Lock()
	if i.knownResources == nil {
		i.knownResources = make(map[string]hdhResource)
	}
	if len(i.knownResources) > 4096 {
		i.knownResources = make(map[string]hdhResource)
	}
	i.knownResources[r.Slug] = r
	i.knownMu.Unlock()
}

func (i *hdhiveInstance) lookupResource(slug string) (hdhResource, bool) {
	i.knownMu.RLock()
	defer i.knownMu.RUnlock()
	r, ok := i.knownResources[slug]
	return r, ok
}

func (i *hdhiveInstance) lockSlug(slug string) func() {
	i.slugLockMu.Lock()
	if i.slugLocks == nil {
		i.slugLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := i.slugLocks[slug]
	if !ok {
		mu = &sync.Mutex{}
		i.slugLocks[slug] = mu
	}
	i.slugLockMu.Unlock()
	mu.Lock()
	return mu.Unlock
}

// providerForWebsite 把站点的 website 映射成 vfsplugin 的 provider 标识。
func providerForWebsite(website string) string {
	switch website {
	case "115":
		return "115"
	case "123":
		return "123"
	case "189":
		return "cloud189"
	case "aliPan":
		return "aliyun"
	case "quark":
		return "quark"
	case "baiDu":
		return "baidu"
	case "xunLei":
		return "xunlei"
	case "guangYa":
		return "guangyapan"
	case "pikPak":
		return "pikpak"
	case "139", "uc":
		return website
	default:
		return website
	}
}

// sourceKindForWebsite 决定资源类型（cloud_share / ed2k / magnet）。
func sourceKindForWebsite(website string) string {
	switch strings.ToLower(strings.TrimSpace(website)) {
	case "ed2k":
		return "ed2k"
	case "magnet":
		return "magnet"
	case "":
		return ""
	default:
		return "cloud_share"
	}
}

func normalizeMediaType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tv", "series", "show", "电视剧", "剧集":
		return "tv"
	case "movie", "film", "电影":
		return "movie"
	default:
		return "movie"
	}
}

var (
	reSeasonEp = regexp.MustCompile(`(?i)\bS(\d{1,2})E(\d{1,3})(?:\s*[-~]\s*E?(\d{1,3}))?`)
	reSeason   = regexp.MustCompile(`(?i)\bS(\d{1,2})\b`)
	reCNSeason = regexp.MustCompile(`第\s*(\d{1,2})\s*季`)
	reCNEp     = regexp.MustCompile(`第\s*(\d{1,3})\s*[-~至]\s*(\d{1,3})\s*集`)
)

// parseSeasonEpisode 从资源标题里解析季 / 集信息。
func parseSeasonEpisode(title string) (season, episode int) {
	if m := reSeasonEp.FindStringSubmatch(title); len(m) >= 2 {
		season, _ = strconv.Atoi(m[1])
		if len(m) >= 2 {
			episode, _ = strconv.Atoi(m[2])
		}
		return
	}
	if m := reSeason.FindStringSubmatch(title); len(m) >= 2 {
		season, _ = strconv.Atoi(m[1])
	}
	if season == 0 {
		if m := reCNSeason.FindStringSubmatch(title); len(m) >= 2 {
			season, _ = strconv.Atoi(m[1])
		}
	}
	if m := reCNEp.FindStringSubmatch(title); len(m) >= 2 {
		episode, _ = strconv.Atoi(m[1])
	}
	return
}

// buildResourceItem 把站点资源对象转换成 vfsplugin.SourceItem。
func (i *hdhiveInstance) buildResourceItem(r hdhResource, req vfsplugin.SourceSearchRequest, mediaType string) vfsplugin.SourceItem {
	slug := strings.TrimSpace(r.Slug)
	sourceKind := sourceKindForWebsite(r.Website)
	provider := providerForWebsite(r.Website)
	if sourceKind == "" {
		sourceKind = "cloud_share"
	}
	if sourceKind != "cloud_share" && provider == "" {
		provider = sourceKind
	}

	unlocked := r.IsUnlocked
	downloadURL := ""
	receiveCode := ""
	requiresUnlock := true
	unlockCost := r.UnlockPoints
	if r.ActualUnlockPoints != nil && *r.ActualUnlockPoints >= 0 {
		unlockCost = *r.ActualUnlockPoints
	}
	if r.IsFreeForUser != nil && *r.IsFreeForUser {
		unlockCost = 0
	}
	if unlockCost < 0 {
		unlockCost = 0
	}

	if cached, ok := i.store.GetUnlocked(slug); ok {
		downloadURL = strings.TrimSpace(firstNonEmptyString(cached.FullURL, cached.URL))
		receiveCode = strings.TrimSpace(cached.AccessCode)
		unlocked = true
	} else if r.FullURL != "" || (r.IsUnlocked && r.URL != "") {
		// 只有已解锁（或站点直接下发完整链接）的资源才暴露链接
		downloadURL = strings.TrimSpace(firstNonEmptyString(r.FullURL, r.URL))
		receiveCode = strings.TrimSpace(r.AccessCode)
		unlocked = true
	}
	if unlocked {
		requiresUnlock = false
		unlockCost = 0
	}

	season, episode := parseSeasonEpisode(r.Title)
	itemSeason := season
	if itemSeason == 0 && mediaType == "tv" && r.Season > 0 {
		itemSeason = r.Season
	}
	if itemSeason == 0 && mediaType == "tv" {
		itemSeason = req.Season
	}
	if episode == 0 && r.Episode > 0 {
		episode = r.Episode
	}

	ed2k := ""
	if sourceKind == "ed2k" || strings.HasPrefix(strings.ToLower(downloadURL), "ed2k://") {
		if strings.HasPrefix(strings.ToLower(downloadURL), "ed2k://") {
			ed2k = downloadURL
		}
	}
	if sourceKind == "magnet" && !strings.HasPrefix(strings.ToLower(downloadURL), "magnet:") && r.URL != "" {
		downloadURL = r.URL
	}

	title, subtitle := buildResourceTitleSubtitle(r, mediaType, itemSeason, episode)

	category := mediaType
	if category == "" {
		category = "movie"
	}

	return vfsplugin.SourceItem{
		ExternalID:     formatExternalID(slug),
		SourceKind:     sourceKind,
		Provider:       provider,
		Category:       category,
		Title:          title,
		Subtitle:       subtitle,
		DetailURL:      i.client.baseURLString() + "/resource/" + slug,
		DownloadURL:    downloadURL,
		ReceiveCode:    receiveCode,
		ED2K:           ed2k,
		TMDBID:         firstPositiveInt(r.TMDBID, req.TMDBID),
		Season:         itemSeason,
		Episode:        episode,
		SizeBytes:      parseSizeBytes(r.ShareSize),
		PublishedAt:    firstPositiveInt64(r.CreatedAt, r.UpdatedAt),
		RequiresUnlock: requiresUnlock,
		UnlockCost:     unlockCost,
		Unlocked:       unlocked,
	}
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func firstPositiveInt64(vals ...int64) int64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func buildResourceTitleSubtitle(r hdhResource, mediaType string, season, episode int) (string, string) {
	title := strings.TrimSpace(r.Title)
	if title == "" {
		title = "影巢资源 " + shortID(r.Slug)
	}
	lower := strings.ToLower(title)

	var specs []string
	addSpec := func(val string) {
		v := strings.TrimSpace(val)
		if v == "" {
			return
		}
		if !strings.Contains(lower, strings.ToLower(v)) {
			specs = append(specs, v)
		}
	}
	for _, res := range r.VideoResolution {
		addSpec(res)
		break
	}
	if len(r.Source) > 0 {
		addSpec(r.Source[0])
	}
	if mediaType == "tv" && season > 0 {
		tag := fmt.Sprintf("S%02d", season)
		if episode > 0 {
			tag = fmt.Sprintf("S%02dE%02d", season, episode)
		}
		if !strings.Contains(lower, strings.ToLower(tag)) && !strings.Contains(title, fmt.Sprintf("第%d季", season)) {
			specs = append(specs, tag)
		}
	}
	for _, sub := range r.SubtitleLanguage {
		if strings.Contains(sub, "中") {
			addSpec("中字")
			break
		}
	}

	outTitle := title
	if len(specs) > 0 {
		outTitle = title + " [" + strings.Join(specs, " ") + "]"
	}

	var subParts []string
	if s := strings.TrimSpace(r.ShareSize); s != "" {
		subParts = append(subParts, s)
	}
	if r.Website != "" {
		subParts = append(subParts, providerForWebsite(r.Website))
	}
	if r.Publisher != "" {
		subParts = append(subParts, "分享者 "+r.Publisher)
	}
	if r.UnlockedUsersCount > 0 {
		subParts = append(subParts, fmt.Sprintf("%d 人已解锁", r.UnlockedUsersCount))
	}
	if r.Remark != "" {
		remark := r.Remark
		if len(remark) > 60 {
			remark = remark[:60] + "…"
		}
		subParts = append(subParts, remark)
	}
	return outTitle, strings.Join(subParts, " · ")
}

// SearchSources 按 TMDB ID 检索影巢资源。
func (i *hdhiveInstance) SearchSources(ctx context.Context, req vfsplugin.SourceSearchRequest) (*vfsplugin.SourceItemsResponse, error) {
	if req.TMDBID <= 0 {
		return &vfsplugin.SourceItemsResponse{
			Items:    []vfsplugin.SourceItem{},
			Warnings: []string{"影巢按 TMDB ID 精确检索，请从发现/订阅或带 TMDB ID 的搜索发起"},
		}, nil
	}
	mediaType := normalizeMediaType(req.Kind)
	limit := req.Limit
	if limit <= 0 {
		limit = 50
	}

	providerFilter := make(map[string]struct{}, len(req.Providers))
	for _, p := range req.Providers {
		if norm := strings.ToLower(strings.TrimSpace(p)); norm != "" {
			providerFilter[norm] = struct{}{}
		}
	}

	resources, _, err := i.client.listResources(ctx, mediaType, req.TMDBID, 1)
	if err != nil {
		return nil, err
	}
	if len(resources) == 0 {
		return &vfsplugin.SourceItemsResponse{Items: []vfsplugin.SourceItem{}}, nil
	}

	items := make([]vfsplugin.SourceItem, 0, len(resources))
	for _, r := range resources {
		if strings.TrimSpace(r.Slug) == "" {
			continue
		}
		if isInactiveResourceStatus(r.ValidStatus) {
			continue
		}
		i.rememberResource(r)

		sourceKind := sourceKindForWebsite(r.Website)
		if sourceKind == "" {
			sourceKind = "cloud_share"
		}
		if sourceKind != "cloud_share" && !i.includeOffline {
			continue
		}
		if len(providerFilter) > 0 {
			provider := strings.ToLower(providerForWebsite(r.Website))
			if _, ok := providerFilter[provider]; !ok {
				if _, ok2 := providerFilter[strings.ToLower(r.Website)]; !ok2 {
					continue
				}
			}
		}

		item := i.buildResourceItem(r, req, mediaType)
		items = append(items, item)
		if len(items) >= limit {
			break
		}
	}
	return &vfsplugin.SourceItemsResponse{Items: items}, nil
}

func isInactiveResourceStatus(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "invalid", "expired", "deleted", "removed", "blocked", "banned", "violation":
		return true
	}
	return false
}

// FetchSourcePayload 取回资源链接；采用权威询价 + 3 态周免护栏 + 单 slug 并发互斥 + 解锁恢复表 + 0 盲重试防扣费。
func (i *hdhiveInstance) FetchSourcePayload(ctx context.Context, req vfsplugin.SourcePayloadRequest) (*vfsplugin.SourcePayloadResponse, error) {
	slug, ok := parseExternalID(firstNonEmptyString(req.ExternalID, req.DownloadURL))
	if !ok {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "无效的影巢资源标识: %q", req.ExternalID)
	}

	// 1) 本地解锁缓存命中 -> 0 网络请求、0 积分
	if cached, found := i.store.GetUnlocked(slug); found {
		return buildPayloadResponse(firstNonEmptyString(cached.FullURL, cached.URL), cached.AccessCode, 0, true), nil
	}

	// 2) 单 slug 互斥锁（防止双击/并发订阅重复扣分），进锁后二次检查缓存
	unlockSlug := i.lockSlug(slug)
	defer unlockSlug()

	if cached, found := i.store.GetUnlocked(slug); found {
		return buildPayloadResponse(firstNonEmptyString(cached.FullURL, cached.URL), cached.AccessCode, 0, true), nil
	}

	// 3) 解锁恢复表命中 -> 优先从本地恢复表重新解析，严禁再次调用上游解锁导致重复扣分
	if rec, found := i.store.GetUnlockRecovery(slug); found {
		if u, code, full, parsedOK := extractLinkFromText(rec.RawText, rec.AccessCode); parsedOK {
			finalURL := firstNonEmptyString(full, u)
			i.store.SaveUnlocked(UnlockedResourceRecord{
				Slug:         slug,
				URL:          firstNonEmptyString(u, finalURL),
				AccessCode:   code,
				FullURL:      finalURL,
				CostPoints:   0, // 避免重复计入今日支出
				AlreadyOwned: true,
				UnlockedAt:   i.client.now().Unix(),
			}, i.client.now())
			return buildPayloadResponse(finalURL, code, 0, true), nil
		}
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "该资源（%s）此前已在上游解锁但链接解析失败并已登记恢复表，为防重复扣分已阻止重复调用上游；如需强制重试请先清理本地解锁缓存", slug)
	}

	// 4) 权威解锁前询价（支持 /shares/{slug} 的渠道 n/s/t/p 先实时询价）
	known, hasKnown := i.lookupResource(slug)
	var quote *shareQuote
	if i.client.mode.supportsShareDetail() {
		if q, qErr := i.client.GetShareDetail(ctx, slug); qErr == nil && q != nil {
			quote = q
			if q.Resource != nil {
				known = *q.Resource
				hasKnown = true
				i.rememberResource(known)
				if q.IsUnlocked && strings.TrimSpace(firstNonEmptyString(q.Resource.FullURL, q.Resource.URL)) != "" {
					finalURL := strings.TrimSpace(firstNonEmptyString(q.Resource.FullURL, q.Resource.URL))
					i.store.SaveUnlocked(UnlockedResourceRecord{
						Slug:         slug,
						Title:        q.Resource.Title,
						Website:      q.Resource.Website,
						URL:          firstNonEmptyString(q.Resource.URL, finalURL),
						AccessCode:   q.Resource.AccessCode,
						FullURL:      finalURL,
						CostPoints:   0,
						AlreadyOwned: true,
						UnlockedAt:   i.client.now().Unix(),
					}, i.client.now())
					return buildPayloadResponse(finalURL, q.Resource.AccessCode, 0, true), nil
				}
			}
		} else if qErr != nil && !req.AllowPaidUnlock && !hasKnown {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "解锁前询价失败且缺少本地价格信息，已按安全策略拒绝自动解锁: %v", qErr)
		}
	}

	// 5) 3 态周免与积分预算护栏（绝不让本地周免覆盖 is_free_for_user == false 或 actual_unlock_points > 0）
	effectiveCost, err := i.checkUnlockBillingGuard(ctx, req.AllowPaidUnlock, known, hasKnown, quote)
	if err != nil {
		return nil, err
	}

	// 6) 解锁频控（最小间隔 + 每分钟上限）
	if err := i.client.reserveUnlockSlotWithGap(i.maxUnlocksPerMin, i.minUnlockGap); err != nil {
		return nil, err
	}

	// 7) 调解锁接口（0 盲重试）
	res, err := i.client.unlockResource(ctx, slug)
	if err != nil {
		// 若上游已返回 200 成功但链接解析失败，将原始候选写入恢复表防止重复扣分
		if res != nil && strings.TrimSpace(res.RawCandidate) != "" {
			i.store.SaveUnlockRecovery(UnlockRecoveryRecord{
				Slug:       slug,
				RawText:    res.RawCandidate,
				AccessCode: res.AccessCode,
				CostPoints: res.CostPoints,
				SavedAt:    i.client.now().Unix(),
			}, i.client.now())
		}
		return nil, err
	}
	finalURL := strings.TrimSpace(firstNonEmptyString(res.FullURL, res.URL))
	if finalURL == "" {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "影巢解锁成功但未返回资源链接（slug=%s）", slug)
	}
	receiveCode := strings.TrimSpace(res.AccessCode)
	costPoints := res.CostPoints
	if costPoints <= 0 && effectiveCost > 0 && !res.AlreadyOwned {
		costPoints = effectiveCost
	}
	if costPoints > 0 && !res.AlreadyOwned {
		i.client.adjustLastPoints(-costPoints)
	}

	// 8) 本地缓存，后续同 slug 不再扣积分
	i.store.SaveUnlocked(UnlockedResourceRecord{
		Slug:         slug,
		Title:        known.Title,
		Website:      known.Website,
		URL:          firstNonEmptyString(res.URL, finalURL),
		AccessCode:   receiveCode,
		FullURL:      finalURL,
		CostPoints:   costPoints,
		AlreadyOwned: res.AlreadyOwned,
		UnlockedAt:   i.client.now().Unix(),
	}, i.client.now())

	return buildPayloadResponse(finalURL, receiveCode, costPoints, res.AlreadyOwned), nil
}

// checkUnlockBillingGuard 实现权威询价 + 3 态周免判定 + 积分预算/保底护栏（fail-closed）。
func (i *hdhiveInstance) checkUnlockBillingGuard(
	ctx context.Context,
	allowPaidUnlock bool,
	known hdhResource,
	hasKnown bool,
	quote *shareQuote,
) (int, error) {
	alreadyUnlocked := (quote != nil && quote.IsUnlocked) || (hasKnown && known.IsUnlocked)
	if alreadyUnlocked {
		return 0, nil
	}

	var isFreeForUser *bool
	var actualCost *int
	var listCost *int
	if quote != nil {
		isFreeForUser = quote.IsFreeForUser
		actualCost = quote.ActualUnlockPoints
		listCost = quote.UnlockPoints
	}
	if isFreeForUser == nil && hasKnown {
		isFreeForUser = known.IsFreeForUser
	}
	if actualCost == nil && hasKnown {
		actualCost = known.ActualUnlockPoints
	}
	if listCost == nil && hasKnown && known.HasUnlockPoints {
		v := known.UnlockPoints
		listCost = &v
	}

	// 价格非法（负数）一律 fail-closed
	if actualCost != nil && *actualCost < 0 {
		return 0, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "上游返回异常解锁价格（%d），已按安全策略拦截", *actualCost)
	}
	if listCost != nil && *listCost < 0 {
		return 0, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "上游返回异常标价（%d），已按安全策略拦截", *listCost)
	}

	effectiveCost := 0
	costKnown := false
	explicitlyNotFree := isFreeForUser != nil && !*isFreeForUser
	explicitActualPaid := actualCost != nil && *actualCost > 0

	switch {
	case isFreeForUser != nil && *isFreeForUser:
		effectiveCost = 0
		costKnown = true
	case actualCost != nil:
		effectiveCost = *actualCost
		costKnown = true
	case listCost != nil:
		effectiveCost = *listCost
		costKnown = true
	}

	// 未知价格：手动显式放行（AllowPaidUnlock）外一律 fail-closed
	if !costKnown {
		if allowPaidUnlock {
			return 0, nil
		}
		return 0, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "影巢未知该资源积分消耗，已按安全策略拦截自动解锁，请重新搜索或在主动搜索中手动解锁")
	}

	if allowPaidUnlock {
		return effectiveCost, nil
	}

	// 3 态周免判定：仅当 is_free_for_user == nil 且无明确 actual_unlock_points > 0 时，才可查询周免额度
	if effectiveCost > 0 && !explicitlyNotFree && !explicitActualPaid && isFreeForUser == nil {
		me, ok := i.client.getCachedMe(meFreshnessMaxAge)
		if !ok {
			freshMe, mErr := i.client.GetMe(ctx)
			if mErr != nil {
				// fail-closed：刷新 /me 失败时绝不把资源当免费
				return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "刷新账号周免与积分快照失败，已拒绝自动解锁: %v", mErr)
			}
			me = freshMe
		}
		wf := me.WeeklyFree
		if wf == nil && (i.client.mode.supportsWeeklyQuota() || i.client.mode.supportsVIPEntitlements()) {
			if qwf, qErr := i.client.GetWeeklyFreeQuota(ctx); qErr == nil {
				wf = qwf
			}
		}
		if me.User.VIP && wf != nil && wf.Known && (wf.Unlimited || wf.Remaining > 0) {
			return 0, nil
		}
	}

	if effectiveCost == 0 {
		return 0, nil
	}

	// 付费解锁预算护栏
	if !i.autoUnlockPaid {
		return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "该影巢资源需消耗 %d 积分，自动解锁已关闭（可在插件设置中开启或在主动搜索中手动解锁）", effectiveCost)
	}
	if i.maxUnlockCostPerItem > 0 && effectiveCost > i.maxUnlockCostPerItem {
		return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "该影巢资源需消耗 %d 积分，超出单次自动解锁上限 %d", effectiveCost, i.maxUnlockCostPerItem)
	}
	todaySpent := i.store.TodaySpent(i.client.now())
	if i.dailyPointBudget > 0 && todaySpent+effectiveCost > i.dailyPointBudget {
		return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "影巢今日已消耗 %d 积分，本次需 %d 积分，超出每日预算 %d", todaySpent, effectiveCost, i.dailyPointBudget)
	}
	if i.minPointsReserve > 0 {
		pts, okPts := i.client.getLastKnownPoints()
		if _, fresh := i.client.getCachedMe(meFreshnessMaxAge); !fresh {
			if freshMe, mErr := i.client.GetMe(ctx); mErr == nil && freshMe != nil {
				pts = freshMe.User.Points
				okPts = true
			} else if !okPts {
				return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "无法确认影巢当前积分余额（保底 %d），已拒绝自动解锁", i.minPointsReserve)
			}
		}
		if okPts && pts-effectiveCost < i.minPointsReserve {
			return effectiveCost, vfsplugin.NewError(vfsplugin.ErrCodeRiskBlocked, "影巢当前剩余约 %d 积分，解锁将低于保底保留积分 %d", pts, i.minPointsReserve)
		}
	}
	return effectiveCost, nil
}

func buildPayloadResponse(resolvedURL, receiveCode string, costPoints int, already bool) *vfsplugin.SourcePayloadResponse {
	u := strings.TrimSpace(resolvedURL)
	uLower := strings.ToLower(u)
	if strings.HasPrefix(uLower, "magnet:?") {
		return &vfsplugin.SourcePayloadResponse{
			Kind:            "magnet",
			Magnet:          u,
			URL:             u,
			InfoHash:        vfsplugin.ExtractMagnetInfoHash(u),
			CostPoints:      costPoints,
			AlreadyUnlocked: already,
		}
	}
	return &vfsplugin.SourcePayloadResponse{
		Kind:            "link",
		URL:             u,
		ReceiveCode:     strings.TrimSpace(receiveCode),
		CostPoints:      costPoints,
		AlreadyUnlocked: already,
	}
}

// GetSourceDetail 按资源 slug 拉取详情（n/s/t/p 走权威 /shares/{slug}，其余渠道回退搜源缓存）。
func (i *hdhiveInstance) GetSourceDetail(ctx context.Context, req vfsplugin.SourceDetailRequest) (*vfsplugin.SourceItem, error) {
	slug, ok := parseExternalID(firstNonEmptyString(req.ExternalID, req.DetailURL))
	if !ok {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "无效的影巢资源标识: %q", req.ExternalID)
	}
	r, err := i.client.getResource(ctx, slug)
	if err != nil {
		if known, found := i.lookupResource(slug); found {
			r = &known
		} else {
			return nil, err
		}
	}
	item := i.buildResourceItem(*r, vfsplugin.SourceSearchRequest{TMDBID: r.TMDBID, Kind: r.MediaType}, normalizeMediaType(r.MediaType))
	return &item, nil
}

var _ = time.Now
