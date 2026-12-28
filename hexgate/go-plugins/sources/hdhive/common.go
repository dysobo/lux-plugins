package main

// 本文件保留影巢 Symedia 代理模式共用的类型、响应模型与 JSON 解析辅助。

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBaseURL         = "https://re0.me"
	defaultUserAgent       = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
	defaultMinIntervalSec  = 2.5
	defaultMaxUnlockPerMin = 4
	maxResponseBodyBytes   = 8 << 20
)

type apiEnvelope struct {
	Success     bool            `json:"success"`
	Code        json.RawMessage `json:"code"`
	Message     string          `json:"message"`
	Description string          `json:"description"`
	Data        json.RawMessage `json:"data"`
}

func (e *apiEnvelope) codeString() string {
	raw := strings.TrimSpace(string(e.Code))
	raw = strings.Trim(raw, `"`)
	if raw == "" || raw == "null" {
		return ""
	}
	return raw
}

type openAPIResult struct {
	Status  int
	Header  http.Header
	Body    []byte
	Envelop apiEnvelope
}

type openAPIError struct {
	Status            int
	Code              string
	ErrorClass        string
	Message           string
	Description       string
	RetryAfterSeconds int
	LimitScope        string
}

func (e *openAPIError) Error() string {
	if e == nil {
		return ""
	}
	msg := firstNonEmptyString(e.Description, e.Message)
	if e.Code != "" && msg != "" {
		return fmt.Sprintf("re0 OpenAPI %s: %s", e.Code, msg)
	}
	if msg != "" {
		return "re0 OpenAPI: " + msg
	}
	if e.Code != "" {
		return "re0 OpenAPI " + e.Code
	}
	return fmt.Sprintf("re0 OpenAPI HTTP %d", e.Status)
}

type hdhUser struct {
	ID                int64  `json:"id"`
	Username          string `json:"username"`
	Nickname          string `json:"nickname"`
	Email             string `json:"email"`
	AvatarURL         string `json:"avatar_url"`
	Points            int    `json:"points"`
	VIP               bool   `json:"vip"`
	VIPLevel          string `json:"vip_level"`
	VIPUntil          string `json:"vip_until"`
	ConsecutiveSignin int    `json:"consecutive_signin"`
	CheckedInToday    bool   `json:"checked_in_today"`
	CheckedIn         bool   `json:"checked_in"`
	Role              string `json:"role"`
	IsBanned          bool   `json:"is_banned"`
	Level             string `json:"level"`
}

type weeklyFreeQuota struct {
	Limit     int
	Used      int
	Remaining int
	Unlimited bool
	Known     bool
}

type shareQuote struct {
	Slug               string
	IsUnlocked         bool
	IsFreeForUser      *bool
	ActualUnlockPoints *int
	UnlockPoints       *int
	Resource           *hdhResource
	UpdatedAt          time.Time
}

type meResult struct {
	User        hdhUser
	UnlockCount int
	WeeklyFree  *weeklyFreeQuota
	FetchedAt   time.Time
}

func parseUser(m map[string]any) hdhUser {
	u := hdhUser{
		ID:                toInt64(firstOf(m, "id", "user_id", "uid")),
		Username:          toStr(firstOf(m, "username", "user_name", "name")),
		Nickname:          toStr(firstOf(m, "nickname", "nick_name", "display_name")),
		Email:             toStr(firstOf(m, "email")),
		AvatarURL:         toStr(firstOf(m, "avatar_url", "avatar")),
		Points:            toInt(firstOf(m, "points", "point", "balance")),
		VIP:               toBool(firstOf(m, "vip", "is_vip", "is_vip_user", "is_forever_vip")) || strings.EqualFold(toStr(firstOf(m, "level", "vip_level")), "vip") || strings.EqualFold(toStr(firstOf(m, "level", "vip_level")), "forever_vip"),
		VIPLevel:          toStr(firstOf(m, "vip_level", "level")),
		VIPUntil:          toStr(firstOf(m, "vip_until", "vip_expire_at", "vip_expired_at")),
		ConsecutiveSignin: toInt(firstOf(m, "consecutive_signin", "consecutive_days", "checkin_streak", "continuous_signin_days")),
		CheckedInToday:    toBool(firstOf(m, "checked_in_today", "is_checked_in_today", "today_checked_in", "checkin_status")),
		CheckedIn:         toBool(firstOf(m, "checked_in")),
		Role:              toStr(firstOf(m, "role")),
		IsBanned:          toBool(firstOf(m, "is_blocked", "is_banned", "banned")),
		Level:             toStr(firstOf(m, "level")),
	}
	if u.Nickname == "" {
		u.Nickname = u.Username
	}
	return u
}

type hdhResource struct {
	Slug               string
	Title              string
	Website            string
	URL                string
	AccessCode         string
	FullURL            string
	UnlockPoints       int
	HasUnlockPoints    bool
	ActualUnlockPoints *int
	IsFreeForUser      *bool
	IsUnlocked         bool
	ShareSize          string
	VideoResolution    []string
	Source             []string
	SubtitleLanguage   []string
	SubtitleType       []string
	Remark             string
	UnlockedUsersCount int
	Publisher          string
	TMDBID             int
	MediaType          string
	Season             int
	Episode            int
	CreatedAt          int64
	UpdatedAt          int64
	ValidStatus        string
	ValidMessage       string
	IsCompleted        bool
}

func parseResourceListPayload(raw json.RawMessage) ([]hdhResource, int) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, 0
	}
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil {
		return resourcesFromMaps(arr), len(arr)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, 0
	}
	total := toInt(firstOf(obj, "total", "total_count", "count"))
	for _, key := range []string{"list", "items", "resources", "data", "rows", "records", "result"} {
		if v, ok := obj[key]; ok {
			switch t := v.(type) {
			case []any:
				maps := make([]map[string]any, 0, len(t))
				for _, it := range t {
					if m, ok := it.(map[string]any); ok {
						maps = append(maps, m)
					}
				}
				if total == 0 {
					total = len(maps)
				}
				return resourcesFromMaps(maps), total
			case map[string]any:
				sub, subTotal := parseResourceListPayload(mustMarshal(t))
				if total == 0 {
					total = subTotal
				}
				return sub, total
			}
		}
	}
	return nil, total
}

func resourcesFromMaps(maps []map[string]any) []hdhResource {
	out := make([]hdhResource, 0, len(maps))
	for _, m := range maps {
		r := parseResourceMap(m)
		if r.Slug == "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func parseResourceMap(m map[string]any) hdhResource {
	r := hdhResource{
		Slug:               toStr(firstOf(m, "slug", "resource_slug", "uuid")),
		Title:              toStr(firstOf(m, "title", "name", "resource_title")),
		Website:            normalizeWebsite(toStr(firstOf(m, "website", "pan_type", "provider", "driver", "pan"))),
		URL:                toStr(firstOf(m, "url", "share_url", "link", "media_url")),
		AccessCode:         toStr(firstOf(m, "access_code", "share_code", "receive_code", "code")),
		FullURL:            toStr(firstOf(m, "full_url", "complete_url")),
		UnlockPoints:       toInt(firstOf(m, "unlock_points", "points", "cost_points", "unlock_cost")),
		IsUnlocked:         toBool(firstOf(m, "is_unlocked", "unlocked", "owned", "already_owned")),
		ShareSize:          toStr(firstOf(m, "share_size", "size", "total_size")),
		Remark:             toStr(firstOf(m, "remark", "description", "note")),
		UnlockedUsersCount: toInt(firstOf(m, "unlocked_users_count", "unlock_count", "unlocked_count")),
		TMDBID:             toInt(firstOf(m, "tmdb_id", "tmdbId")),
		MediaType:          strings.ToLower(toStr(firstOf(m, "media_type", "mediaType", "type"))),
		Season:             toInt(firstOf(m, "season", "season_number")),
		Episode:            toInt(firstOf(m, "episode", "episode_number")),
		ValidStatus:        toStr(firstOf(m, "resource_validate_status", "validate_status")),
		ValidMessage:       toStr(firstOf(m, "resource_validate_message", "validate_message")),
		IsCompleted:        toBool(firstOf(m, "is_completed", "completed")),
	}
	r.VideoResolution = toStrSlice(firstOf(m, "video_resolution", "resolution", "resolutions"))
	if v := firstOf(m, "unlock_points", "points", "cost_points", "unlock_cost"); v != nil {
		r.HasUnlockPoints = true
	}
	if v, ok := m["actual_unlock_points"]; ok && v != nil {
		n := toInt(v)
		r.ActualUnlockPoints = &n
	}
	if v, ok := m["is_free_for_user"]; ok && v != nil {
		if b, okB := asOptBool(v); okB {
			r.IsFreeForUser = &b
		}
	}
	r.Source = toStrSlice(firstOf(m, "source", "sources"))
	r.SubtitleLanguage = toStrSlice(firstOf(m, "subtitle_language", "subtitle_languages"))
	r.SubtitleType = toStrSlice(firstOf(m, "subtitle_type", "subtitle_types"))
	r.CreatedAt = parseFlexTime(firstOf(m, "created_at", "createdAt", "publish_time"))
	r.UpdatedAt = parseFlexTime(firstOf(m, "updated_at", "updatedAt"))
	if u, ok := m["user"].(map[string]any); ok {
		r.Publisher = toStr(firstOf(u, "nickname", "username", "name"))
	}
	if r.Publisher == "" {
		r.Publisher = toStr(firstOf(m, "publisher", "username", "user_name"))
	}
	if r.FullURL == "" && r.IsUnlocked && r.URL != "" {
		r.FullURL = composeFullURL(r.URL, r.AccessCode, r.Website)
	}
	return r
}

// normalizeWebsite 统一网盘类型标识。
func normalizeWebsite(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "unknown":
		return ""
	case "115", "115pan", "pan115", "115网盘":
		return "115"
	case "123", "123pan", "pan123", "123云盘":
		return "123"
	case "189", "cloud189", "tianyi", "天翼":
		return "189"
	case "alipan", "aliyun", "ali", "aliyundrive", "阿里云盘":
		return "aliPan"
	case "quark", "夸克":
		return "quark"
	case "baidu", "baidupan", "baiDu", "bd", "百度":
		return "baiDu"
	case "xunlei", "xunLei", "xl", "迅雷":
		return "xunLei"
	case "139", "mcloud", "移动云盘":
		return "139"
	case "guangya", "guangYa", "gy", "光鸭":
		return "guangYa"
	case "pikpak", "pikPak", "pik":
		return "pikPak"
	case "uc", "ucpan":
		return "uc"
	case "ed2k":
		return "ed2k"
	case "magnet", "bt", "torrent":
		return "magnet"
	default:
		return s
	}
}

// composeFullURL 参考前端 u() 的 115 链接补全逻辑。
func composeFullURL(base, accessCode, website string) string {
	base = strings.TrimSpace(base)
	accessCode = strings.TrimSpace(accessCode)
	if base == "" {
		return ""
	}
	if accessCode == "" {
		return base
	}
	if strings.Contains(base, "pwd=") || strings.Contains(base, "password=") {
		return base
	}
	if website == "115" {
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		return base + sep + "password=" + neturl.QueryEscape(accessCode)
	}
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	return base + sep + "pwd=" + neturl.QueryEscape(accessCode)
}

// getResource 获取单条资源详情（GET /api/customer/resources/{slug}）。

type hdhFileItem struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	Ext  string `json:"extension"`
}

type hdhFileList struct {
	Provider     string
	ShareTitle   string
	FileCount    int
	ResultType   string
	Files        []hdhFileItem
	ValidStatus  string
	ValidMessage string
}

type unlockResult struct {
	URL          string
	AccessCode   string
	FullURL      string
	AlreadyOwned bool
	CostPoints   int
	Message      string
	RawCandidate string
}

type signinResult struct {
	CheckedIn bool
	Message   string
	Points    int
}

func parseOpenAPIResourceListPayload(raw json.RawMessage) ([]hdhResource, int) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, 0
	}
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil {
		return openAPIResourcesFromMaps(arr), len(arr)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, 0
	}
	total := toInt(firstOf(obj, "total", "total_count", "count"))
	for _, key := range []string{"list", "items", "resources", "data", "rows", "records", "result"} {
		if v, ok := obj[key]; ok {
			switch t := v.(type) {
			case []any:
				maps := make([]map[string]any, 0, len(t))
				for _, it := range t {
					if m, ok := it.(map[string]any); ok {
						maps = append(maps, m)
					}
				}
				if total == 0 {
					total = len(maps)
				}
				return openAPIResourcesFromMaps(maps), total
			case map[string]any:
				sub, subTotal := parseOpenAPIResourceListPayload(mustMarshal(t))
				if total == 0 {
					total = subTotal
				}
				return sub, total
			}
		}
	}
	return nil, total
}

func openAPIResourcesFromMaps(maps []map[string]any) []hdhResource {
	out := make([]hdhResource, 0, len(maps))
	for _, m := range maps {
		r := parseOpenAPIResourceMap(m)
		if r.Slug == "" {
			continue
		}
		out = append(out, r)
	}
	return out
}

func parseOpenAPIResourceMap(m map[string]any) hdhResource {
	r := parseResourceMap(m)
	if pan := toStr(firstOf(m, "pan_type", "provider")); pan != "" {
		r.Website = normalizeWebsite(pan)
	}
	// OpenAPI 资源列表里的 media_url 是站内媒体详情页地址，不是网盘分享链接。
	if !hasAnyKey(m, "url", "share_url", "link") {
		r.URL = ""
	}
	if !hasAnyKey(m, "full_url", "complete_url") {
		r.FullURL = ""
	}
	if !hasAnyKey(m, "access_code", "share_code", "receive_code") {
		r.AccessCode = ""
	}
	return r
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		if v, ok := m[key]; !ok {
			continue
		} else if s, ok := v.(string); !ok || strings.TrimSpace(s) != "" {
			return true
		}
	}
	return false
}

func mustMarshal(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func firstOf(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func toStr(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func toInt(v any) int { return int(toInt64(v)) }

func toInt64(v any) int64 {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		return int64(t)
	case int:
		return int64(t)
	case int64:
		return t
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return int64(f)
		}
	}
	return 0
}

func toBool(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case float64:
		return t != 0
	case int:
		return t != 0
	case int64:
		return t != 0
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true", "1", "yes", "on", "已签到":
			return true
		default:
			return false
		}
	}
	return false
}

func toStrSlice(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return nil
		}
		parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '/' || r == '|' })
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			if s := toStr(it); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}

func parseFlexTime(v any) int64 {
	switch t := v.(type) {
	case nil:
		return 0
	case float64:
		n := int64(t)
		if n > 1e12 {
			return n / 1000
		}
		return n
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n > 1e12 {
				return n / 1000
			}
			return n
		}
		for _, layout := range []string{time.RFC3339, time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05Z07:00"} {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.Unix()
			}
		}
	}
	return 0
}

func truncateForError(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// randomHex 生成 n 字节随机数的十六进制字符串（n=16 时即 32 位 hex，与前端一致）。

func firstNonEmptyString(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}
