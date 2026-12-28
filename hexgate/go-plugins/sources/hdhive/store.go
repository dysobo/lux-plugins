package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// UnlockedResourceRecord 缓存已解锁的资源链接，避免重复消耗积分。
type UnlockedResourceRecord struct {
	Slug         string `json:"slug"`
	Title        string `json:"title,omitempty"`
	Website      string `json:"website,omitempty"`
	URL          string `json:"url"`
	AccessCode   string `json:"access_code,omitempty"`
	FullURL      string `json:"full_url,omitempty"`
	CostPoints   int    `json:"cost_points,omitempty"`
	AlreadyOwned bool   `json:"already_owned,omitempty"`
	UnlockedAt   int64  `json:"unlocked_at"`
}

// UnlockRecoveryRecord 记录“上游解锁返回成功但本地提取链接失败”的原始候选文本，
// 后续重试优先从恢复表解析，确保 0 次重复调用上游、绝不重复扣分。
type UnlockRecoveryRecord struct {
	Slug       string `json:"slug"`
	RawText    string `json:"raw_text,omitempty"`
	AccessCode string `json:"access_code,omitempty"`
	CostPoints int    `json:"cost_points,omitempty"`
	SavedAt    int64  `json:"saved_at"`
}

// ChannelCredentials 统一保存 7 条影巢渠道的凭据（含刷新后的 token 与免回调会话标识）。
type ChannelCredentials struct {
	Channel            string `json:"channel,omitempty"`
	AccessToken        string `json:"access_token,omitempty"`
	RefreshToken       string `json:"refresh_token,omitempty"`
	AccessExpiresAt    int64  `json:"access_expires_at,omitempty"`
	RefreshExpiresAt   int64  `json:"refresh_expires_at,omitempty"`
	APIKey             string `json:"api_key,omitempty"`
	InstanceID         string `json:"instance_id,omitempty"`
	InstanceSecret     string `json:"instance_secret,omitempty"`
	SymediaUserID      string `json:"symedia_user_id,omitempty"`
	ProxyUserKey       string `json:"proxy_user_key,omitempty"`
	ProxySecret        string `json:"proxy_secret,omitempty"`
	SymediaRefreshText string `json:"symedia_refresh_expires_at,omitempty"`
	TGTO123InstallID   string `json:"tgto123_install_id,omitempty"`
	OneStrmSDKAccount  string `json:"onestrm_sdk_account_id,omitempty"`
	OneStrmOAuthState  string `json:"onestrm_oauth_state,omitempty"`
	Username           string `json:"username,omitempty"`
	AccountUID         string `json:"account_uid,omitempty"`
}

type persistedState struct {
	Unlocked                 map[string]UnlockedResourceRecord `json:"unlocked,omitempty"`
	UnlockRecovery           map[string]UnlockRecoveryRecord   `json:"unlock_recovery,omitempty"`
	DailySpent               map[string]int                    `json:"daily_spent,omitempty"`
	LastCheckinDate          string                            `json:"last_checkin_date,omitempty"`
	LastCheckinResult        string                            `json:"last_checkin_result,omitempty"`
	SymediaProxyUserID       string                            `json:"symedia_proxy_userid,omitempty"`
	SymediaProxyUserKey      string                            `json:"symedia_proxy_user_key,omitempty"`
	SymediaProxyRefreshUntil string                            `json:"symedia_proxy_refresh_expires_at,omitempty"`
	SymediaProxyUsername     string                            `json:"symedia_proxy_username,omitempty"`
	SymediaProxyCfgUserID    string                            `json:"symedia_proxy_cfg_userid,omitempty"`
	SymediaProxyCfgUserKey   string                            `json:"symedia_proxy_cfg_user_key,omitempty"`
	ChannelCreds             map[string]ChannelCredentials     `json:"channel_creds,omitempty"`
	ChannelCfgHashes         map[string]string                 `json:"channel_cfg_hashes,omitempty"`
}

type stateStore struct {
	mu   sync.Mutex
	path string
	data persistedState
}

func newStateStore(stateDir, instanceID string) *stateStore {
	s := &stateStore{
		data: persistedState{
			Unlocked:         make(map[string]UnlockedResourceRecord),
			UnlockRecovery:   make(map[string]UnlockRecoveryRecord),
			DailySpent:       make(map[string]int),
			ChannelCreds:     make(map[string]ChannelCredentials),
			ChannelCfgHashes: make(map[string]string),
		},
	}
	cleanDir := strings.TrimSpace(stateDir)
	if cleanDir != "" {
		safeID := sanitizeFileComponent(instanceID)
		if safeID == "" {
			safeID = "default"
		}
		s.path = filepath.Join(cleanDir, "hdhive", safeID+".json")
		s.loadLocked()
	}
	return s
}

func sanitizeFileComponent(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (s *stateStore) loadLocked() {
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil || len(raw) == 0 {
		return
	}
	var parsed persistedState
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return
	}
	if parsed.Unlocked == nil {
		parsed.Unlocked = make(map[string]UnlockedResourceRecord)
	}
	if parsed.UnlockRecovery == nil {
		parsed.UnlockRecovery = make(map[string]UnlockRecoveryRecord)
	}
	if parsed.DailySpent == nil {
		parsed.DailySpent = make(map[string]int)
	}
	if parsed.ChannelCreds == nil {
		parsed.ChannelCreds = make(map[string]ChannelCredentials)
	}
	if parsed.ChannelCfgHashes == nil {
		parsed.ChannelCfgHashes = make(map[string]string)
	}
	s.data = parsed
}

func (s *stateStore) saveLocked() {
	if s.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.path), 0o755)
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.path)
}

func shanghaiDateKey(now time.Time) string {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		loc = time.FixedZone("CST", 8*3600)
	}
	return now.In(loc).Format("2006-01-02")
}

func (s *stateStore) GetUnlocked(slug string) (UnlockedResourceRecord, bool) {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return UnlockedResourceRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.data.Unlocked[slug]
	if !ok || strings.TrimSpace(firstNonEmptyString(rec.FullURL, rec.URL)) == "" {
		return UnlockedResourceRecord{}, false
	}
	return rec, true
}

func (s *stateStore) SaveUnlocked(rec UnlockedResourceRecord, now time.Time) {
	rec.Slug = strings.TrimSpace(rec.Slug)
	if rec.Slug == "" || strings.TrimSpace(firstNonEmptyString(rec.FullURL, rec.URL)) == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Unlocked == nil {
		s.data.Unlocked = make(map[string]UnlockedResourceRecord)
	}
	if rec.UnlockedAt == 0 {
		rec.UnlockedAt = now.Unix()
	}
	s.data.Unlocked[rec.Slug] = rec
	delete(s.data.UnlockRecovery, rec.Slug)
	if rec.CostPoints > 0 {
		if s.data.DailySpent == nil {
			s.data.DailySpent = make(map[string]int)
		}
		today := shanghaiDateKey(now)
		s.data.DailySpent[today] += rec.CostPoints
		s.pruneDailySpentLocked(now)
	}
	s.saveLocked()
}

func (s *stateStore) GetUnlockRecovery(slug string) (UnlockRecoveryRecord, bool) {
	slug = strings.TrimSpace(slug)
	if slug == "" || s == nil {
		return UnlockRecoveryRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.data.UnlockRecovery[slug]
	if !ok || strings.TrimSpace(rec.RawText) == "" {
		return UnlockRecoveryRecord{}, false
	}
	return rec, true
}

func (s *stateStore) SaveUnlockRecovery(rec UnlockRecoveryRecord, now time.Time) {
	if s == nil {
		return
	}
	rec.Slug = strings.TrimSpace(rec.Slug)
	rec.RawText = strings.TrimSpace(rec.RawText)
	if rec.Slug == "" || rec.RawText == "" {
		return
	}
	if len(rec.RawText) > maxOfflineURLBytes {
		rec.RawText = rec.RawText[:maxOfflineURLBytes]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.UnlockRecovery == nil {
		s.data.UnlockRecovery = make(map[string]UnlockRecoveryRecord)
	}
	if rec.SavedAt == 0 {
		rec.SavedAt = now.Unix()
	}
	s.data.UnlockRecovery[rec.Slug] = rec
	s.saveLocked()
}

func (s *stateStore) DeleteUnlockRecovery(slug string) {
	if s == nil {
		return
	}
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.data.UnlockRecovery[slug]; ok {
		delete(s.data.UnlockRecovery, slug)
		s.saveLocked()
	}
}

func (s *stateStore) pruneDailySpentLocked(now time.Time) {
	cutoff := shanghaiDateKey(now.AddDate(0, 0, -30))
	for k := range s.data.DailySpent {
		if k < cutoff {
			delete(s.data.DailySpent, k)
		}
	}
}

func (s *stateStore) TodaySpent(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.DailySpent[shanghaiDateKey(now)]
}

func (s *stateStore) UnlockedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.data.Unlocked)
}

func (s *stateStore) ClearUnlocked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.data.Unlocked)
	s.data.Unlocked = make(map[string]UnlockedResourceRecord)
	s.data.UnlockRecovery = make(map[string]UnlockRecoveryRecord)
	s.saveLocked()
	return n
}

func (s *stateStore) GetCheckinState() (lastDate, lastResult string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.LastCheckinDate, s.data.LastCheckinResult
}

func (s *stateStore) SaveCheckinResult(dateKey, result string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.LastCheckinDate = dateKey
	s.data.LastCheckinResult = result
	s.saveLocked()
}

func (s *stateStore) SymediaProxyAccount() (userID, userKey, refreshExpiresAt, username string) {
	if s == nil {
		return "", "", "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimSpace(s.data.SymediaProxyUserID),
		strings.TrimSpace(s.data.SymediaProxyUserKey),
		strings.TrimSpace(s.data.SymediaProxyRefreshUntil),
		strings.TrimSpace(s.data.SymediaProxyUsername)
}

func (s *stateStore) SaveSymediaProxyAccount(userID, userKey, refreshExpiresAt, username string) {
	if s == nil {
		return
	}
	userID = strings.TrimSpace(userID)
	userKey = strings.TrimSpace(userKey)
	refreshExpiresAt = strings.TrimSpace(refreshExpiresAt)
	username = strings.TrimSpace(username)
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	if userID != "" && s.data.SymediaProxyUserID != userID {
		s.data.SymediaProxyUserID = userID
		changed = true
	}
	if userKey != "" && s.data.SymediaProxyUserKey != userKey {
		s.data.SymediaProxyUserKey = userKey
		changed = true
	}
	if refreshExpiresAt != "" && s.data.SymediaProxyRefreshUntil != refreshExpiresAt {
		s.data.SymediaProxyRefreshUntil = refreshExpiresAt
		changed = true
	}
	if username != "" && s.data.SymediaProxyUsername != username {
		s.data.SymediaProxyUsername = username
		changed = true
	}
	if changed {
		s.saveLocked()
	}
}

func (s *stateStore) SymediaProxyConfigSnapshot() (userID, userKey string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.TrimSpace(s.data.SymediaProxyCfgUserID), strings.TrimSpace(s.data.SymediaProxyCfgUserKey)
}

func (s *stateStore) SaveSymediaProxyConfigSnapshot(userID, userKey string) {
	if s == nil {
		return
	}
	userID = strings.TrimSpace(userID)
	userKey = strings.TrimSpace(userKey)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.SymediaProxyCfgUserID == userID && s.data.SymediaProxyCfgUserKey == userKey {
		return
	}
	s.data.SymediaProxyCfgUserID = userID
	s.data.SymediaProxyCfgUserKey = userKey
	s.saveLocked()
}

func (s *stateStore) GetChannelCreds(mode channelMode) (ChannelCredentials, bool) {
	if s == nil {
		return ChannelCredentials{}, false
	}
	key := string(parseChannelMode(string(mode)))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.ChannelCreds != nil {
		if c, ok := s.data.ChannelCreds[key]; ok {
			return c, true
		}
	}
	if key == string(channelSymedia) && (s.data.SymediaProxyUserID != "" || s.data.SymediaProxyUserKey != "") {
		return ChannelCredentials{
			Channel:            key,
			SymediaUserID:      s.data.SymediaProxyUserID,
			ProxyUserKey:       s.data.SymediaProxyUserKey,
			SymediaRefreshText: s.data.SymediaProxyRefreshUntil,
			Username:           s.data.SymediaProxyUsername,
		}, true
	}
	return ChannelCredentials{}, false
}

func (s *stateStore) SaveChannelCreds(mode channelMode, creds ChannelCredentials) {
	if s == nil {
		return
	}
	key := string(parseChannelMode(string(mode)))
	creds.Channel = key
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.ChannelCreds == nil {
		s.data.ChannelCreds = make(map[string]ChannelCredentials)
	}
	s.data.ChannelCreds[key] = creds
	if key == string(channelSymedia) {
		if creds.SymediaUserID != "" {
			s.data.SymediaProxyUserID = creds.SymediaUserID
		}
		if creds.ProxyUserKey != "" {
			s.data.SymediaProxyUserKey = creds.ProxyUserKey
		}
		if creds.SymediaRefreshText != "" {
			s.data.SymediaProxyRefreshUntil = creds.SymediaRefreshText
		}
		if creds.Username != "" {
			s.data.SymediaProxyUsername = creds.Username
		}
	}
	s.saveLocked()
}

func (s *stateStore) GetChannelCfgHash(mode channelMode) string {
	if s == nil {
		return ""
	}
	key := string(parseChannelMode(string(mode)))
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.ChannelCfgHashes[key]
}

func (s *stateStore) SaveChannelCfgHash(mode channelMode, hash string) {
	if s == nil {
		return
	}
	key := string(parseChannelMode(string(mode)))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.ChannelCfgHashes == nil {
		s.data.ChannelCfgHashes = make(map[string]string)
	}
	if s.data.ChannelCfgHashes[key] == hash {
		return
	}
	s.data.ChannelCfgHashes[key] = hash
	s.saveLocked()
}
