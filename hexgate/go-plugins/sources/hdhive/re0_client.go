package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

type re0ClientOptions struct {
	Mode        channelMode
	BaseURL     string
	SiteBaseURL string
	Secret      string
	UserAgent   string
	Creds       ChannelCredentials
	HTTPClient  *http.Client
	Store       *stateStore
	MinGap      time.Duration
}

// re0Client 是 7 条影巢（RE0 / HDHive）中转渠道的统一协议客户端。
type re0Client struct {
	mode        channelMode
	baseURL     string
	siteBaseURL string
	secret      string
	userAgent   string

	httpClient *http.Client
	store      *stateStore
	minGap     time.Duration

	// Symedia (s) 会话状态与单调递增序列号
	sessionMu     sync.Mutex
	sessionID     string
	sessionKey    []byte
	sessionExpiry time.Time
	sequence      int

	// Token 渠道 (n / c / p) 单飞刷新互斥锁
	refreshMu sync.Mutex

	mu            sync.Mutex
	creds         ChannelCredentials
	lastReqAt     time.Time
	lastUnlockAt  time.Time
	unlockStamps  []time.Time
	cooldownUntil time.Time
	lastPoints    int
	hasPoints     bool
	lastMe        *meResult
	lastMeAt      time.Time
}

func newRE0Client(opts re0ClientOptions) *re0Client {
	mode := parseChannelMode(string(opts.Mode))
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		baseURL = mode.defaultBaseURL()
	}
	siteBaseURL := strings.TrimRight(strings.TrimSpace(opts.SiteBaseURL), "/")
	if siteBaseURL == "" {
		siteBaseURL = defaultBaseURL
	}
	secret := strings.TrimSpace(opts.Secret)
	if mode == channelSymedia && secret == "" {
		secret = firstNonEmptyString(opts.Creds.ProxySecret, defaultSymediaProxySecret)
	}
	creds := opts.Creds
	creds.Channel = string(mode)
	if mode == channelNextEmby && strings.TrimSpace(creds.APIKey) == "" {
		creds.APIKey = defaultNextEmbyAPIKey
	}
	return &re0Client{
		mode:        mode,
		baseURL:     baseURL,
		siteBaseURL: siteBaseURL,
		secret:      secret,
		userAgent:   strings.TrimSpace(opts.UserAgent),
		httpClient:  opts.HTTPClient,
		store:       opts.Store,
		minGap:      opts.MinGap,
		creds:       creds,
	}
}

func (c *re0Client) now() time.Time { return time.Now() }

func (c *re0Client) close() {
	if c == nil || c.httpClient == nil {
		return
	}
	if tr, ok := c.httpClient.Transport.(*http.Transport); ok && tr != nil {
		tr.CloseIdleConnections()
	}
}

func (c *re0Client) baseURLString() string {
	if c == nil {
		return defaultBaseURL
	}
	if strings.TrimSpace(c.siteBaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.siteBaseURL), "/")
	}
	return defaultBaseURL
}

func (c *re0Client) getCreds() ChannelCredentials {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.creds
}

func (c *re0Client) setCreds(creds ChannelCredentials, persist bool) {
	creds.Channel = string(c.mode)
	c.mu.Lock()
	c.creds = creds
	c.mu.Unlock()
	if persist && c.store != nil {
		c.store.SaveChannelCreds(c.mode, creds)
	}
}

func (c *re0Client) hasAuthConfigured() bool {
	if c == nil {
		return false
	}
	cr := c.getCreds()
	switch c.mode {
	case channelSymedia:
		return strings.TrimSpace(cr.SymediaUserID) != "" && strings.TrimSpace(cr.ProxyUserKey) != ""
	case channelNextEmby, channelCMS, channelEmbyPulse:
		return strings.TrimSpace(cr.AccessToken) != "" || strings.TrimSpace(cr.RefreshToken) != ""
	case channelEmbyToolkit:
		return strings.TrimSpace(cr.InstanceID) != "" && strings.TrimSpace(cr.InstanceSecret) != ""
	case channelTGTO123:
		return strings.TrimSpace(cr.TGTO123InstallID) != ""
	case channelOneStrm:
		return strings.TrimSpace(cr.OneStrmSDKAccount) != ""
	default:
		return false
	}
}

func (c *re0Client) authModeLabel() string {
	if c == nil {
		return "未配置"
	}
	if c.mode == channelSymedia {
		if !c.hasAuthConfigured() {
			return "Symedia 代理（缺少授权）"
		}
		return "Symedia 代理模式"
	}
	if !c.hasAuthConfigured() {
		return c.mode.displayName() + "（缺少授权）"
	}
	return c.mode.displayName()
}

// setAccount 兼容 Symedia 代理回调保存接口。
func (c *re0Client) setAccount(userID, userKey, refreshExpiresAt, username string) {
	c.mu.Lock()
	if strings.TrimSpace(userID) != "" {
		c.creds.SymediaUserID = strings.TrimSpace(userID)
	}
	if strings.TrimSpace(userKey) != "" {
		c.creds.ProxyUserKey = strings.TrimSpace(userKey)
	}
	if strings.TrimSpace(refreshExpiresAt) != "" {
		c.creds.SymediaRefreshText = strings.TrimSpace(refreshExpiresAt)
	}
	if strings.TrimSpace(username) != "" {
		c.creds.Username = strings.TrimSpace(username)
	}
	snap := c.creds
	c.mu.Unlock()
	if c.store != nil {
		c.store.SaveChannelCreds(c.mode, snap)
	}
	c.resetSession()
}

func (c *re0Client) account() (string, string) {
	cr := c.getCreds()
	return cr.SymediaUserID, cr.ProxyUserKey
}

func (c *re0Client) resetSession() {
	c.sessionMu.Lock()
	c.sessionID = ""
	if c.sessionKey != nil {
		zeroBytes(c.sessionKey)
		c.sessionKey = nil
	}
	c.sessionExpiry = time.Time{}
	c.sequence = 0
	c.sessionMu.Unlock()
}

func (c *re0Client) waitGap(ctx context.Context) error {
	if c.minGap <= 0 {
		return nil
	}
	c.mu.Lock()
	wait := time.Until(c.lastReqAt.Add(c.minGap))
	c.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(wait):
		return nil
	}
}

func (c *re0Client) markRequest() {
	c.mu.Lock()
	c.lastReqAt = time.Now()
	c.mu.Unlock()
}

func (c *re0Client) checkCooldown() error {
	c.mu.Lock()
	until := c.cooldownUntil
	c.mu.Unlock()
	if rem := time.Until(until); rem > 0 {
		return vfsplugin.NewError(vfsplugin.ErrCodeRateLimited, "影巢渠道（%s）处于上游冷却中，请 %d 秒后重试", c.mode.displayName(), int(rem.Seconds())+1)
	}
	return nil
}

func (c *re0Client) applyCooldown(sec int) {
	if sec <= 0 {
		return
	}
	until := time.Now().Add(time.Duration(sec) * time.Second)
	c.mu.Lock()
	if until.After(c.cooldownUntil) {
		c.cooldownUntil = until
	}
	c.mu.Unlock()
}

func (c *re0Client) setLastPoints(pts int) {
	c.mu.Lock()
	c.lastPoints = pts
	c.hasPoints = true
	c.mu.Unlock()
}

func (c *re0Client) adjustLastPoints(delta int) {
	c.mu.Lock()
	if c.hasPoints {
		c.lastPoints += delta
	}
	if c.lastMe != nil {
		c.lastMe.User.Points += delta
	}
	c.mu.Unlock()
}

func (c *re0Client) getLastKnownPoints() (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastPoints, c.hasPoints
}

func (c *re0Client) getCachedMe(maxAge time.Duration) (*meResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastMe == nil || c.lastMeAt.IsZero() {
		return nil, false
	}
	if maxAge > 0 && time.Since(c.lastMeAt) > maxAge {
		return nil, false
	}
	cp := *c.lastMe
	if c.lastMe.WeeklyFree != nil {
		wf := *c.lastMe.WeeklyFree
		cp.WeeklyFree = &wf
	}
	return &cp, true
}

func (c *re0Client) reserveUnlockSlot(maxPerMin int) error {
	return c.reserveUnlockSlotWithGap(maxPerMin, defaultUnlockMinGap)
}

func (c *re0Client) reserveUnlockSlotWithGap(maxPerMin int, minUnlockGap time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if minUnlockGap > 0 && !c.lastUnlockAt.IsZero() && now.Sub(c.lastUnlockAt) < minUnlockGap {
		rem := int(minUnlockGap.Seconds()-now.Sub(c.lastUnlockAt).Seconds()) + 1
		if rem < 1 {
			rem = 1
		}
		return vfsplugin.NewError(vfsplugin.ErrCodeRateLimited, "影巢解锁请求过于频繁，请至少间隔 %d 秒后重试（剩余 %d 秒）", int(minUnlockGap.Seconds()), rem)
	}
	if maxPerMin > 0 {
		cutoff := now.Add(-time.Minute)
		kept := c.unlockStamps[:0]
		for _, t := range c.unlockStamps {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		c.unlockStamps = kept
		if len(c.unlockStamps) >= maxPerMin {
			return vfsplugin.NewError(vfsplugin.ErrCodeRateLimited, "影巢解锁频率达到本地限制（%d 次/分钟），请稍后再试", maxPerMin)
		}
		c.unlockStamps = append(c.unlockStamps, now)
	}
	c.lastUnlockAt = now
	return nil
}

// ── Symedia (s) 握手与签名请求 ───────────────────────────────────────────────

func (c *re0Client) createSymediaSessionLocked(ctx context.Context) error {
	if err := validateSymediaBaseURL(c.baseURL); err != nil {
		return &openAPIError{Status: http.StatusBadRequest, Code: "invalid_request", ErrorClass: "invalid_request", Message: err.Error()}
	}
	clientNonce, err := symediaTokenURLSafe(32)
	if err != nil {
		return fmt.Errorf("Symedia 代理生成 nonce 失败: %w", err)
	}
	clientProof := symediaProof(c.secret, "client", clientNonce)
	body, _ := json.Marshal(map[string]any{
		"client_nonce": clientNonce,
		"client_proof": clientProof,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/auth/session", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", symediaProxyUserAgent)
	c.markRequest()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("Symedia 代理会话请求失败: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChannelBodyBytes))
	if err != nil {
		return fmt.Errorf("Symedia 代理会话响应读取失败: %w", err)
	}
	var out struct {
		Success bool   `json:"success"`
		Code    string `json:"code"`
		Message string `json:"message"`
		Data    struct {
			SessionID   string `json:"session_id"`
			ServerNonce string `json:"server_nonce"`
			ServerProof string `json:"server_proof"`
			ExpiresIn   int64  `json:"expires_in"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return &openAPIError{Status: resp.StatusCode, Code: "proxy_session_invalid", ErrorClass: "schema_changed", Message: fmt.Sprintf("Symedia 代理会话响应非 JSON: %s", truncateForError(raw, 200))}
	}
	if resp.StatusCode != http.StatusOK || !out.Success {
		return &openAPIError{Status: resp.StatusCode, Code: firstNonEmptyString(out.Code, "proxy_session_failed"), ErrorClass: classifyChannelErrorCode(out.Code, resp.StatusCode), Message: firstNonEmptyString(out.Message, truncateForError(raw, 200))}
	}
	if strings.TrimSpace(out.Data.SessionID) == "" || strings.TrimSpace(out.Data.ServerNonce) == "" {
		return &openAPIError{Status: resp.StatusCode, Code: "proxy_session_invalid", ErrorClass: "schema_changed", Message: "Symedia 代理会话响应缺少 session_id 或 server_nonce"}
	}
	if !hmac.Equal([]byte(strings.ToLower(out.Data.ServerProof)), []byte(symediaProof(c.secret, "server", out.Data.ServerNonce))) {
		return &openAPIError{Status: resp.StatusCode, Code: "proxy_server_proof_invalid", ErrorClass: "credential_invalid", Message: "Symedia 代理 server_proof 校验失败"}
	}
	key := symediaSessionKey(c.secret, clientNonce, out.Data.ServerNonce)
	ttl := time.Duration(out.Data.ExpiresIn) * time.Second
	if ttl < 60*time.Second {
		ttl = 60 * time.Second
	}
	if c.sessionKey != nil {
		zeroBytes(c.sessionKey)
	}
	c.sessionID = out.Data.SessionID
	c.sessionKey = key
	c.sessionExpiry = time.Now().Add(ttl)
	c.sequence = 0
	return nil
}

func (c *re0Client) symediaSignatureState(ctx context.Context) (sessionID string, sessionKey []byte, sequence int, err error) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.sessionID == "" || c.sessionKey == nil || time.Now().Add(symediaSessionRefreshSkew).After(c.sessionExpiry) {
		if err := c.createSymediaSessionLocked(ctx); err != nil {
			return "", nil, 0, err
		}
	}
	c.sequence++
	return c.sessionID, append([]byte(nil), c.sessionKey...), c.sequence, nil
}

// ── 统一物理请求构造与发送（7 渠道） ────────────────────────────────────────

func (c *re0Client) doPhysical(ctx context.Context, method, physicalPath string, payload any, opts doCallOptions) (json.RawMessage, string, error) {
	if c == nil || c.httpClient == nil {
		return nil, "", &openAPIError{Status: http.StatusInternalServerError, Code: "client_not_ready", ErrorClass: "unknown", Message: "影巢 HTTP 客户端未初始化"}
	}
	if !opts.skipCooldown {
		if err := c.checkCooldown(); err != nil {
			return nil, "", err
		}
	}
	if !opts.skipGap {
		if err := c.waitGap(ctx); err != nil {
			return nil, "", err
		}
	}

	creds := c.getCreds()
	upperMethod := strings.ToUpper(method)
	var bodyBytes []byte
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, "", fmt.Errorf("影巢请求体序列化失败: %w", err)
		}
		bodyBytes = raw
	} else if c.mode == channelOneStrm {
		bodyBytes = []byte("{}")
	}

	var (
		headers http.Header
		reqURL  = c.baseURL + physicalPath
		err     error
	)

	switch c.mode {
	case channelSymedia:
		if strings.TrimSpace(c.secret) == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "proxy_not_configured", ErrorClass: "credential_invalid", Message: "Symedia 代理共享密钥未配置"}
		}
		sid, skey, seq, sErr := c.symediaSignatureState(ctx)
		if sErr != nil {
			return nil, "", sErr
		}
		defer zeroBytes(skey)
		bodyHash := sha256Hex(bodyBytes)
		sig := symediaRequestSignature(skey, upperMethod, physicalPath, sid, seq, bodyHash, creds.ProxyUserKey)
		headers = make(http.Header)
		headers.Set("Accept", "*/*")
		headers.Set("User-Agent", symediaProxyUserAgent)
		if bodyBytes != nil {
			headers.Set("Content-Type", "application/json")
		}
		headers.Set("X-Proxy-Session", sid)
		headers.Set("X-Proxy-Sequence", strconv.Itoa(seq))
		headers.Set("X-Proxy-Body-SHA256", bodyHash)
		headers.Set("X-Proxy-User-Key", strings.TrimSpace(creds.ProxyUserKey))
		headers.Set("X-Proxy-Signature", sig)

	case channelTGTO123:
		iid := strings.TrimSpace(creds.TGTO123InstallID)
		if iid == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "缺少 TGTO123 install_id，请先完成授权"}
		}
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		nc, nErr := symediaTokenURLSafe(16)
		if nErr != nil {
			return nil, "", nErr
		}
		canonical := tgto123CanonicalRequest(upperMethod, physicalPath, iid, ts, nc, bodyBytes)
		sig, sErr := tgto123SignCanonical(canonical)
		if sErr != nil {
			return nil, "", sErr
		}
		headers = make(http.Header)
		headers.Set("Accept", "*/*")
		headers.Set("User-Agent", tgto123UserAgent)
		if bodyBytes != nil {
			headers.Set("Content-Type", "application/json")
		}
		headers.Set("X-Install-Id", iid)
		headers.Set("X-Timestamp", ts)
		headers.Set("X-Nonce", nc)
		headers.Set("X-Signature", sig)

	case channelOneStrm:
		upperMethod = http.MethodPost
		headers, err = onestrmBuildHeaders(physicalPath, bodyBytes, 0, "")
		if err != nil {
			return nil, "", err
		}

	case channelNextEmby:
		headers = make(http.Header)
		headers.Set("Accept", "application/json")
		headers.Set("User-Agent", nextEmbyUserAgent)
		headers.Set("X-API-Key", firstNonEmptyString(creds.APIKey, defaultNextEmbyAPIKey))
		if bodyBytes != nil {
			headers.Set("Content-Type", "application/json")
		}
		if !opts.omitAuthHeader && strings.TrimSpace(creds.AccessToken) != "" {
			headers.Set("Authorization", "Bearer "+strings.TrimSpace(creds.AccessToken))
		}

	case channelCMS:
		headers = make(http.Header)
		headers.Set("Accept", "application/json")
		headers.Set("User-Agent", cmsProxyUserAgent)
		if bodyBytes != nil {
			headers.Set("Content-Type", "application/json")
		}

	case channelEmbyToolkit:
		headers = make(http.Header)
		headers.Set("Accept", "application/json")
		headers.Set("User-Agent", embyToolkitUserAgent)
		if bodyBytes != nil || physicalPath != "/api/etk/register" {
			headers.Set("Content-Type", "application/json")
		}
		if !opts.omitAuthHeader {
			if strings.TrimSpace(creds.InstanceID) != "" {
				headers.Set("x-etk-instance-id", strings.TrimSpace(creds.InstanceID))
			}
			if strings.TrimSpace(creds.InstanceSecret) != "" {
				headers.Set("x-etk-instance-secret", strings.TrimSpace(creds.InstanceSecret))
			}
		}

	case channelEmbyPulse:
		headers = make(http.Header)
		headers.Set("Accept", "application/json")
		headers.Set("User-Agent", embyPulseUserAgent)
		if bodyBytes != nil {
			headers.Set("Content-Type", "application/json")
		}
		// 严禁向 EmbyPulse 发送 X-API-Key！
		if !opts.omitAuthHeader && strings.TrimSpace(creds.AccessToken) != "" {
			headers.Set("Authorization", "Bearer "+strings.TrimSpace(creds.AccessToken))
		}
	}

	var reader io.Reader
	if bodyBytes != nil {
		reader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, upperMethod, reqURL, reader)
	if err != nil {
		return nil, "", fmt.Errorf("影巢请求构造失败: %w", err)
	}
	req.Header = headers

	c.markRequest()
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("影巢渠道（%s）请求失败: %w", c.mode.displayName(), err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChannelBodyBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("影巢渠道响应读取失败: %w", err)
	}

	// Symedia 403 仅当命中代理签名/会话错时重握手并重试一次（绝不对业务 403 或 5xx 盲重发）
	if c.mode == channelSymedia && resp.StatusCode == http.StatusForbidden && !opts.retriedSession && symediaLooksLikeProxyAuthError(raw) {
		c.resetSession()
		nextOpts := opts
		nextOpts.retriedSession = true
		return c.doPhysical(ctx, method, physicalPath, payload, nextOpts)
	}

	retryHdr := parseRetryAfterHeader(resp.Header)
	data, topMsg, decErr := decodeChannelResponse(c.mode, resp.StatusCode, raw, retryHdr, opts.checkin)
	if decErr != nil {
		var apiErr *openAPIError
		if errors.As(decErr, &apiErr) {
			if apiErr.RetryAfterSeconds > 0 && (apiErr.ErrorClass == "rate_limited" || apiErr.ErrorClass == "cooldown") {
				c.applyCooldown(apiErr.RetryAfterSeconds)
			}
			// Token 渠道 (n / c / p) 收到明确的 refresh_required 时单飞刷新并重放一次
			if apiErr.ErrorClass == "refresh_required" && c.mode.tokenBacked() && !opts.retriedRefresh && !opts.noRefreshReplay {
				if rErr := c.RefreshToken(ctx, creds.AccessToken); rErr == nil {
					nextOpts := opts
					nextOpts.retriedRefresh = true
					// CMS 需要把最新 access_token 重新写入 payload
					if c.mode == channelCMS {
						if m, ok := payload.(map[string]any); ok {
							cloned := make(map[string]any, len(m))
							for k, v := range m {
								cloned[k] = v
							}
							cloned["access_token"] = c.getCreds().AccessToken
							payload = cloned
						}
					}
					return c.doPhysical(ctx, method, physicalPath, payload, nextOpts)
				}
			}
		}
		return nil, topMsg, decErr
	}

	// OneStrm 响应若带最新 oauth token，写回凭据
	if c.mode == channelOneStrm {
		c.syncOneStrmCredsFromRaw(raw)
	}

	return data, topMsg, nil
}

type doCallOptions struct {
	checkin         bool
	omitAuthHeader  bool
	retriedSession  bool
	retriedRefresh  bool
	noRefreshReplay bool
	skipCooldown    bool
	skipGap         bool
}

func (c *re0Client) syncOneStrmCredsFromRaw(raw []byte) {
	var env map[string]any
	if json.Unmarshal(raw, &env) != nil || env == nil {
		return
	}
	var sources []map[string]any
	sources = append(sources, env)
	if dm, ok := env["data"].(map[string]any); ok {
		sources = append(sources, dm)
		if om, ok := dm["oauth"].(map[string]any); ok {
			sources = append(sources, om)
		}
		if am, ok := dm["account"].(map[string]any); ok {
			sources = append(sources, am)
		}
	}
	c.mu.Lock()
	changed := false
	for _, src := range sources {
		if tok := strings.TrimSpace(toStr(src["access_token"])); tok != "" && tok != c.creds.AccessToken {
			c.creds.AccessToken = tok
			changed = true
		}
		if ref := strings.TrimSpace(toStr(src["refresh_token"])); ref != "" && ref != c.creds.RefreshToken {
			c.creds.RefreshToken = ref
			changed = true
		}
		if st := strings.TrimSpace(toStr(src["oauth_state"])); st != "" && st != c.creds.OneStrmOAuthState {
			c.creds.OneStrmOAuthState = st
			changed = true
		}
	}
	snap := c.creds
	c.mu.Unlock()
	if changed && c.store != nil {
		c.store.SaveChannelCreds(c.mode, snap)
	}
}

// mapAndCall 将统一逻辑路径 /api/open/* 映射到当前渠道并执行请求。
func (c *re0Client) mapAndCall(ctx context.Context, method, logicalPath string, payload map[string]any, opts doCallOptions) (json.RawMessage, string, error) {
	// Token 渠道主动提前刷新（access_token 距过期 <= 60s）
	if c.mode.tokenBacked() && !opts.omitAuthHeader && !opts.noRefreshReplay {
		cr := c.getCreds()
		if cr.RefreshToken != "" && (cr.AccessToken == "" || (cr.AccessExpiresAt > 0 && time.Now().Unix()+60 >= cr.AccessExpiresAt)) {
			_ = c.RefreshToken(ctx, cr.AccessToken)
		}
	}

	creds := c.getCreds()
	m := strings.ToUpper(method)
	var body map[string]any
	if payload != nil {
		body = make(map[string]any, len(payload)+2)
		for k, v := range payload {
			body[k] = v
		}
	}
	if logicalPath == "/api/open/checkin" && c.mode != channelNextEmby {
		if body == nil {
			body = map[string]any{}
		}
		if _, ok := body["is_gambler"]; !ok {
			body["is_gambler"] = false
		}
	}

	var physicalPath string
	var err error
	var sendPayload any
	if body != nil {
		sendPayload = body
	}

	switch c.mode {
	case channelNextEmby:
		if strings.TrimSpace(creds.AccessToken) == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "NextEmby 渠道缺少 access_token，请先完成授权"}
		}
		physicalPath = logicalPath
		if logicalPath == "/api/open/checkin" {
			// NextEmby 签到请求体为空（官方文档要求不发送 body）
			sendPayload = nil
		}

	case channelSymedia:
		physicalPath, err = symediaMapOpenAPIPath(creds.SymediaUserID, creds.ProxyUserKey, logicalPath)
		if err != nil {
			return nil, "", err
		}

	case channelCMS:
		if strings.TrimSpace(creds.AccessToken) == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "CMS 渠道缺少 access_token，请先完成授权"}
		}
		m = http.MethodPost
		if mt, tid, ok := parseResourceLogicalPath(logicalPath); ok {
			body = map[string]any{"resource_type": mt, "tmdb_id": tid}
			physicalPath = cmsAPIPathPrefix + "/resources"
		} else {
			switch logicalPath {
			case "/api/open/me":
				physicalPath = cmsAPIPathPrefix + "/me"
			case "/api/open/checkin":
				physicalPath = cmsAPIPathPrefix + "/checkin"
			case "/api/open/resources/unlock":
				physicalPath = cmsAPIPathPrefix + "/resources/unlock"
			default:
				return nil, "", &openAPIError{Status: http.StatusNotImplemented, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "CMS 渠道不支持接口: " + logicalPath}
			}
		}
		if body == nil {
			body = map[string]any{}
		}
		body["access_token"] = strings.TrimSpace(creds.AccessToken)
		sendPayload = body

	case channelEmbyToolkit:
		if strings.TrimSpace(creds.InstanceID) == "" || strings.TrimSpace(creds.InstanceSecret) == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "EmbyToolkit 渠道缺少 instance 凭据，请先完成授权"}
		}
		if mt, tid, ok := parseResourceLogicalPath(logicalPath); ok {
			physicalPath = "/api/hdhive/resources/" + mt + "/" + tid
		} else {
			switch logicalPath {
			case "/api/open/me":
				physicalPath = "/api/hdhive/me"
			case "/api/open/quota":
				physicalPath = "/api/hdhive/quota"
			case "/api/open/vip/entitlements":
				physicalPath = "/api/hdhive/vip/entitlements"
			case "/api/open/resources/unlock":
				physicalPath = "/api/hdhive/unlock"
			case "/api/open/checkin":
				physicalPath = "/api/hdhive/checkin"
			default:
				return nil, "", &openAPIError{Status: http.StatusNotImplemented, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "EmbyToolkit 渠道不支持接口: " + logicalPath}
			}
		}

	case channelOneStrm:
		sdkID := strings.TrimSpace(creds.OneStrmSDKAccount)
		if sdkID == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "OneStrm 渠道缺少 sdk_account_id，请先完成授权"}
		}
		m = http.MethodPost
		if mt, tid, ok := parseResourceLogicalPath(logicalPath); ok {
			body = map[string]any{"media_type": mt, "tmdb_id": tid}
			physicalPath = "/api/onestrm/open/resources"
		} else {
			switch logicalPath {
			case "/api/open/me":
				physicalPath = "/api/onestrm/open/me"
			case "/api/open/quota":
				physicalPath = "/api/onestrm/open/quota"
			case "/api/open/vip/entitlements":
				physicalPath = "/api/onestrm/open/vip-entitlements"
			case "/api/open/resources/unlock":
				physicalPath = "/api/onestrm/open/unlock"
			case "/api/open/checkin":
				physicalPath = "/api/onestrm/open/checkin"
			default:
				return nil, "", &openAPIError{Status: http.StatusNotImplemented, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "OneStrm 渠道不支持接口: " + logicalPath}
			}
		}
		merged := onestrmAccountBody(creds, sdkID, creds.OneStrmOAuthState)
		for k, v := range body {
			merged[k] = v
		}
		sendPayload = merged

	case channelTGTO123:
		physicalPath, err = tgto123MapOpenAPIPath(creds.TGTO123InstallID, m, logicalPath)
		if err != nil {
			return nil, "", err
		}

	case channelEmbyPulse:
		if strings.TrimSpace(creds.AccessToken) == "" {
			return nil, "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "EmbyPulse 渠道缺少 access_token，请先完成授权"}
		}
		if mt, tid, ok := parseResourceLogicalPath(logicalPath); ok {
			physicalPath = "/hdhive/api/resources/" + mt + "/" + tid
		} else if strings.HasPrefix(logicalPath, "/api/open/shares/") {
			slug := strings.TrimPrefix(logicalPath, "/api/open/shares/")
			if !validateShareSlug(slug) {
				return nil, "", &openAPIError{Status: http.StatusBadRequest, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "无效的资源 slug"}
			}
			physicalPath = "/hdhive/api/shares/" + slug
		} else {
			switch logicalPath {
			case "/api/open/me":
				physicalPath = "/hdhive/api/me"
			case "/api/open/quota":
				physicalPath = "/hdhive/api/quota"
			case "/api/open/vip/weekly-free-quota":
				physicalPath = "/hdhive/api/vip/weekly-free-quota"
			case "/api/open/resources/unlock":
				physicalPath = "/hdhive/api/resources/unlock"
			case "/api/open/checkin":
				physicalPath = "/hdhive/api/checkin"
			default:
				return nil, "", &openAPIError{Status: http.StatusNotImplemented, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "EmbyPulse 渠道不支持接口: " + logicalPath}
			}
		}
	}

	return c.doPhysical(ctx, m, physicalPath, sendPayload, opts)
}

// ── Token 刷新（单飞锁 + 双重检查持久化存储） ─────────────────────────────────

func (c *re0Client) RefreshToken(ctx context.Context, failedAccessToken string) error {
	if !c.mode.tokenBacked() {
		return nil
	}
	c.refreshMu.Lock()
	defer c.refreshMu.Unlock()

	// 1) 双重检查内存与本地持久化，避免并发刷新令单次 refresh_token 失效
	cur := c.getCreds()
	if failedAccessToken != "" && cur.AccessToken != "" && cur.AccessToken != failedAccessToken {
		return nil
	}
	if c.store != nil {
		if persisted, ok := c.store.GetChannelCreds(c.mode); ok {
			if failedAccessToken != "" && persisted.AccessToken != "" && persisted.AccessToken != failedAccessToken {
				c.setCreds(persisted, false)
				return nil
			}
			if persisted.RefreshToken != "" && cur.RefreshToken == "" {
				cur.RefreshToken = persisted.RefreshToken
			}
		}
	}
	if strings.TrimSpace(cur.RefreshToken) == "" {
		return &openAPIError{Status: http.StatusUnauthorized, Code: "OPENAPI_REAUTH_REQUIRED", ErrorClass: "reauth_required", Message: "缺少 refresh_token，请重新授权影巢账号"}
	}

	var path string
	switch c.mode {
	case channelCMS:
		path = cmsAPIPathPrefix + "/oauth/refresh"
	case channelEmbyPulse:
		path = "/hdhive/oauth/refresh"
	default:
		path = "/api/public/openapi/oauth/refresh"
	}

	data, _, err := c.doPhysical(ctx, http.MethodPost, path, map[string]any{
		"refresh_token": strings.TrimSpace(cur.RefreshToken),
	}, doCallOptions{
		omitAuthHeader:  true,
		noRefreshReplay: true,
		skipGap:         true,
	})
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return &openAPIError{Status: http.StatusBadGateway, Code: "schema_changed", ErrorClass: "schema_changed", Message: "刷新令牌响应格式异常"}
	}
	newAccess := strings.TrimSpace(toStr(firstOf(m, "access_token", "token")))
	if newAccess == "" {
		return &openAPIError{Status: http.StatusUnauthorized, Code: "OPENAPI_REAUTH_REQUIRED", ErrorClass: "reauth_required", Message: "刷新令牌响应缺少 access_token，请重新授权"}
	}
	newRefresh := strings.TrimSpace(toStr(firstOf(m, "refresh_token")))
	if newRefresh == "" {
		newRefresh = cur.RefreshToken
	}
	nowUnix := time.Now().Unix()
	if expIn := toInt64(firstOf(m, "expires_in")); expIn > 0 {
		cur.AccessExpiresAt = nowUnix + expIn
	}
	if refExpIn := toInt64(firstOf(m, "refresh_expires_in")); refExpIn > 0 {
		cur.RefreshExpiresAt = nowUnix + refExpIn
	}
	cur.AccessToken = newAccess
	cur.RefreshToken = newRefresh
	c.setCreds(cur, true)
	return nil
}

// ── 业务接口（7 渠道统一实现） ───────────────────────────────────────────────

func (c *re0Client) Ping(ctx context.Context) (map[string]any, error) {
	switch c.mode {
	case channelSymedia, channelTGTO123:
		data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/ping", nil, doCallOptions{})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, nil
	default:
		if c.mode.supportsQuotaEndpoint() {
			q, err := c.GetQuota(ctx)
			if err == nil {
				return q, nil
			}
		}
		me, err := c.GetMe(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"channel":  string(c.mode),
			"username": me.User.Username,
			"points":   me.User.Points,
		}, nil
	}
}

func (c *re0Client) ProxyStatus(ctx context.Context) (map[string]any, error) {
	switch c.mode {
	case channelSymedia:
		userID, userKey := c.account()
		if userID == "" {
			return nil, &openAPIError{Status: http.StatusBadRequest, Code: "proxy_user_missing", ErrorClass: "credential_invalid", Message: "缺少 Symedia 代理 userid"}
		}
		if userKey == "" {
			return nil, &openAPIError{Status: http.StatusBadRequest, Code: "proxy_user_key_missing", ErrorClass: "credential_invalid", Message: "缺少 Symedia 代理 proxy_user_key"}
		}
		data, _, err := c.doPhysical(ctx, http.MethodGet, "/api/v1/users/"+neturl.PathEscape(userID)+"/status", nil, doCallOptions{})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, nil
	case channelEmbyToolkit:
		data, _, err := c.doPhysical(ctx, http.MethodGet, "/api/hdhive/status", nil, doCallOptions{skipGap: true})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, nil
	case channelTGTO123:
		data, _, err := c.doPhysical(ctx, http.MethodGet, "/api/token/status", nil, doCallOptions{skipGap: true})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, nil
	case channelOneStrm:
		cr := c.getCreds()
		body := onestrmAccountBody(cr, cr.OneStrmSDKAccount, cr.OneStrmOAuthState)
		data, _, err := c.doPhysical(ctx, http.MethodPost, "/api/onestrm/oauth/status", body, doCallOptions{skipGap: true})
		if err != nil {
			return nil, err
		}
		var out map[string]any
		_ = json.Unmarshal(data, &out)
		return out, nil
	default:
		return c.Ping(ctx)
	}
}

func (c *re0Client) startOAuth(ctx context.Context, callbackURL string) (authorizeURL, state string, err error) {
	callbackURL = strings.TrimSpace(callbackURL)
	if callbackURL == "" {
		return "", "", &openAPIError{Status: http.StatusBadRequest, Code: "invalid_params", ErrorClass: "invalid_request", Message: "缺少 OAuth 回调地址 callback"}
	}
	q := neturl.Values{"callback": []string{callbackURL}}
	data, _, err := c.doPhysical(ctx, http.MethodPost, "/api/v1/oauth/start?"+q.Encode(), nil, doCallOptions{skipGap: true})
	if err != nil {
		return "", "", err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return "", "", fmt.Errorf("Symedia 代理 OAuth 响应解析失败: %w", err)
	}
	authorizeURL = firstNonEmptyString(toStr(m["authorize_url"]), toStr(m["authorization_url"]), toStr(m["url"]))
	state = toStr(m["state"])
	if authorizeURL == "" {
		return "", "", &openAPIError{Status: http.StatusBadGateway, Code: "proxy_oauth_failed", ErrorClass: "schema_changed", Message: "Symedia 代理 OAuth 响应缺少 authorize_url"}
	}
	return authorizeURL, state, nil
}

func (c *re0Client) GetMe(ctx context.Context) (*meResult, error) {
	data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/me", nil, doCallOptions{})
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return nil, fmt.Errorf("影巢用户信息解析失败: %w", err)
	}
	// 兼容嵌套 user/me 对象
	if sub, ok := m["user"].(map[string]any); ok && sub != nil && firstOf(m, "id", "user_id", "username", "points") == nil {
		m = sub
	}
	u := parseUser(m)
	out := &meResult{
		User:      u,
		FetchedAt: time.Now(),
	}
	if v := firstOf(m, "unlock_count", "unlocked_count"); v != nil {
		out.UnlockCount = toInt(v)
	}
	if wf := parseWeeklyFreeQuotaMap(m); wf != nil {
		out.WeeklyFree = wf
	}
	c.mu.Lock()
	c.lastPoints = u.Points
	c.hasPoints = true
	cp := *out
	if out.WeeklyFree != nil {
		wf := *out.WeeklyFree
		cp.WeeklyFree = &wf
	}
	c.lastMe = &cp
	c.lastMeAt = out.FetchedAt
	c.mu.Unlock()
	return out, nil
}

func (c *re0Client) GetQuota(ctx context.Context) (map[string]any, error) {
	if !c.mode.supportsQuotaEndpoint() {
		return nil, &openAPIError{Status: http.StatusNotImplemented, Code: "not_supported", ErrorClass: "scope_not_allowed", Message: c.mode.displayName() + " 不支持 /quota 接口"}
	}
	data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/quota", nil, doCallOptions{})
	if err != nil {
		return nil, err
	}
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return out, nil
}

func parseWeeklyFreeQuotaMap(m map[string]any) *weeklyFreeQuota {
	if m == nil {
		return nil
	}
	candidates := []map[string]any{m}
	for _, k := range []string{"weekly_free_quota", "weekly_quota", "weekly_free", "quota", "entitlements", "vip"} {
		if sub, ok := m[k].(map[string]any); ok && sub != nil {
			candidates = append(candidates, sub)
		}
	}
	for _, src := range candidates {
		limitV := firstOf(src, "weekly_free_limit", "limit", "total", "weekly_limit", "max")
		usedV := firstOf(src, "weekly_free_used", "used", "weekly_used")
		remV := firstOf(src, "weekly_free_remaining", "remaining", "left", "weekly_remaining")
		unlimV := firstOf(src, "unlimited", "is_unlimited")
		if limitV == nil && usedV == nil && remV == nil && unlimV == nil {
			continue
		}
		wf := &weeklyFreeQuota{
			Limit:     toInt(limitV),
			Used:      toInt(usedV),
			Remaining: toInt(remV),
			Unlimited: toBool(unlimV),
			Known:     true,
		}
		if remV == nil && limitV != nil {
			wf.Remaining = wf.Limit - wf.Used
			if wf.Remaining < 0 {
				wf.Remaining = 0
			}
		}
		return wf
	}
	return nil
}

func (c *re0Client) GetWeeklyFreeQuota(ctx context.Context) (*weeklyFreeQuota, error) {
	switch {
	case c.mode.supportsWeeklyQuota():
		data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/vip/weekly-free-quota", nil, doCallOptions{})
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil && m != nil {
			if wf := parseWeeklyFreeQuotaMap(m); wf != nil {
				return wf, nil
			}
		}
		return nil, nil
	case c.mode.supportsVIPEntitlements():
		data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/vip/entitlements", nil, doCallOptions{})
		if err != nil {
			return nil, err
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil && m != nil {
			if wf := parseWeeklyFreeQuotaMap(m); wf != nil {
				return wf, nil
			}
		}
		return nil, nil
	default:
		return nil, &openAPIError{Status: http.StatusNotImplemented, Code: "not_supported", ErrorClass: "scope_not_allowed", Message: c.mode.displayName() + " 不支持每周免费额度接口"}
	}
}

func (c *re0Client) listResources(ctx context.Context, mediaType string, tmdbID int, _ int) ([]hdhResource, int, error) {
	if tmdbID <= 0 {
		return nil, 0, &openAPIError{Status: http.StatusBadRequest, Code: "invalid_params", ErrorClass: "invalid_request", Message: "TMDB ID 必须大于 0"}
	}
	kind := normalizeMediaType(mediaType)
	data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/resources/"+kind+"/"+strconv.Itoa(tmdbID), nil, doCallOptions{})
	if err != nil {
		return nil, 0, err
	}
	items, total := parseOpenAPIResourceListPayload(data)
	if total == 0 {
		total = len(items)
	}
	return items, total, nil
}

// GetShareDetail 权威解锁前询价（仅 n / s / t / p 支持 GET /api/open/shares/{slug}）。
func (c *re0Client) GetShareDetail(ctx context.Context, slug string) (*shareQuote, error) {
	slug = strings.TrimSpace(slug)
	if !validateShareSlug(slug) {
		return nil, &openAPIError{Status: http.StatusBadRequest, Code: "invalid_params", ErrorClass: "invalid_request", Message: "无效的资源 slug"}
	}
	if !c.mode.supportsShareDetail() {
		return nil, &openAPIError{Status: http.StatusNotImplemented, Code: "not_supported", ErrorClass: "scope_not_allowed", Message: c.mode.displayName() + " 不支持按 slug 查询分享详情"}
	}
	data, _, err := c.mapAndCall(ctx, http.MethodGet, "/api/open/shares/"+slug, nil, doCallOptions{})
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil || m == nil {
		return nil, &openAPIError{Status: http.StatusBadGateway, Code: "schema_changed", ErrorClass: "schema_changed", Message: "分享详情响应格式异常"}
	}
	if sub, ok := m["share"].(map[string]any); ok && sub != nil {
		m = sub
	} else if sub, ok := m["resource"].(map[string]any); ok && sub != nil {
		m = sub
	}
	r := parseOpenAPIResourceMap(m)
	if r.Slug == "" {
		r.Slug = slug
	}
	q := &shareQuote{
		Slug:               r.Slug,
		IsUnlocked:         r.IsUnlocked,
		IsFreeForUser:      r.IsFreeForUser,
		ActualUnlockPoints: r.ActualUnlockPoints,
		Resource:           &r,
		UpdatedAt:          time.Now(),
	}
	if r.HasUnlockPoints {
		pts := r.UnlockPoints
		q.UnlockPoints = &pts
	}
	return q, nil
}

func (c *re0Client) getResource(ctx context.Context, slug string) (*hdhResource, error) {
	q, err := c.GetShareDetail(ctx, slug)
	if err != nil {
		return nil, err
	}
	if q == nil || q.Resource == nil {
		return nil, &openAPIError{Status: http.StatusNotFound, Code: "not_found", ErrorClass: "not_found", Message: "未找到资源详情"}
	}
	return q.Resource, nil
}

// unlockResource 调用解锁接口；按官方计费护栏：绝不对超时/5xx 盲目重发！
func (c *re0Client) unlockResource(ctx context.Context, slug string) (*unlockResult, error) {
	slug = strings.TrimSpace(slug)
	if slug == "" {
		return nil, &openAPIError{Status: http.StatusBadRequest, Code: "invalid_params", ErrorClass: "invalid_request", Message: "缺少资源 slug"}
	}
	data, topMsg, err := c.mapAndCall(ctx, http.MethodPost, "/api/open/resources/unlock", map[string]any{"slug": slug}, doCallOptions{})
	if err != nil {
		return nil, err
	}
	return parseUnlockResponse(slug, data, topMsg)
}

func parseUnlockResponse(slug string, rawData json.RawMessage, topMsg string) (*unlockResult, error) {
	out := &unlockResult{Message: topMsg}
	var parsed any
	_ = json.Unmarshal(rawData, &parsed)

	data, _ := parsed.(map[string]any)
	if data != nil {
		if items, ok := data["items"].([]any); ok {
			for _, it := range items {
				m, ok := it.(map[string]any)
				if !ok {
					continue
				}
				if s := strings.TrimSpace(toStr(firstOf(m, "slug"))); s != "" && s != slug {
					continue
				}
				if v, exists := m["success"]; exists && !toBool(v) {
					continue
				}
				data = m
				break
			}
		}
		if sub, ok := data["data"].(map[string]any); ok && sub != nil && firstOf(data, "url", "share_url", "link", "full_url") == nil {
			data = sub
		}
		out.URL = toStr(firstOf(data, "url", "share_url", "link"))
		out.AccessCode = toStr(firstOf(data, "access_code", "receive_code", "share_code", "pwd", "password", "code"))
		out.FullURL = toStr(firstOf(data, "full_url", "complete_url"))
		out.AlreadyOwned = toBool(firstOf(data, "already_owned", "already", "is_unlocked"))
		out.CostPoints = toInt(firstOf(data, "cost_points", "actual_unlock_points", "points", "unlock_points"))
	}

	// 依次尝试从结构化字段、原始字符串字段中提取并规范化链接（优先保留干净的 url，再参考 full_url 提取密码）
	origFullURL := out.FullURL
	candidates := []string{out.URL, out.FullURL}
	if data != nil {
		for _, k := range []string{"content", "text", "raw", "message"} {
			if s := toStr(data[k]); s != "" {
				candidates = append(candidates, s)
			}
		}
	}
	if s, ok := parsed.(string); ok && strings.TrimSpace(s) != "" {
		candidates = append(candidates, s)
	}
	for _, cand := range candidates {
		if u, code, full, ok := extractLinkFromText(cand, out.AccessCode); ok {
			out.URL = u
			if code != "" {
				out.AccessCode = code
			}
			if origFullURL != "" && (strings.HasPrefix(origFullURL, "http://") || strings.HasPrefix(origFullURL, "https://")) && !strings.HasPrefix(u, "ed2k://") && !strings.HasPrefix(u, "magnet:") {
				out.FullURL = origFullURL
			} else {
				out.FullURL = full
			}
			break
		}
	}
	if out.FullURL == "" && out.URL != "" {
		out.FullURL = composeFullURL(out.URL, out.AccessCode, "")
	}
	if out.URL == "" && out.FullURL == "" {
		// 保存原始候选文本，供调用方写入 unlock_recovery 防止重复扣分
		rawCand := strings.TrimSpace(string(rawData))
		if len(rawCand) > maxOfflineURLBytes {
			rawCand = rawCand[:maxOfflineURLBytes]
		}
		out.RawCandidate = rawCand
		return out, &openAPIError{Status: http.StatusBadGateway, Code: "unlock_link_parse_failed", ErrorClass: "schema_changed", Message: "解锁成功但响应未提取到有效资源链接"}
	}
	return out, nil
}

func (c *re0Client) Signin(ctx context.Context, gambler bool) (*signinResult, error) {
	var payload map[string]any
	if c.mode != channelNextEmby {
		payload = map[string]any{"is_gambler": gambler}
	}
	data, topMsg, err := c.mapAndCall(ctx, http.MethodPost, "/api/open/checkin", payload, doCallOptions{checkin: true})
	if err != nil {
		return nil, err
	}
	out := &signinResult{Message: topMsg, CheckedIn: true}
	var m map[string]any
	if json.Unmarshal(data, &m) == nil && m != nil {
		if v, exists := m["checked_in"]; exists {
			out.CheckedIn = toBool(v)
		} else if toBool(m["already_checked_in"]) || toBool(m["checked_in_today"]) {
			out.CheckedIn = false
		}
		out.Points = toInt(firstOf(m, "points", "points_delta", "reward"))
		out.Message = firstNonEmptyString(toStr(firstOf(m, "message", "msg")), out.Message)
	}
	if out.Message == "" {
		if out.CheckedIn {
			out.Message = "签到完成"
		} else {
			out.Message = "今日已签到"
		}
	}
	if out.Points != 0 {
		c.adjustLastPoints(out.Points)
	}
	return out, nil
}

func (c *re0Client) RevokeAuth(ctx context.Context) error {
	if !c.mode.supportsRevoke() {
		return &openAPIError{Status: http.StatusNotImplemented, Code: "not_supported", ErrorClass: "scope_not_allowed", Message: c.mode.displayName() + " 不支持撤销授权"}
	}
	cr := c.getCreds()
	switch c.mode {
	case channelNextEmby:
		if strings.TrimSpace(cr.RefreshToken) == "" {
			return &openAPIError{Status: http.StatusBadRequest, Code: "invalid_params", ErrorClass: "invalid_request", Message: "缺少 refresh_token，无法调用撤销接口"}
		}
		_, _, err := c.doPhysical(ctx, http.MethodPost, "/api/public/openapi/oauth/revoke", map[string]any{
			"refresh_token": cr.RefreshToken,
		}, doCallOptions{omitAuthHeader: true, noRefreshReplay: true})
		return err
	case channelEmbyToolkit:
		_, _, err := c.doPhysical(ctx, http.MethodDelete, "/api/hdhive/authorization", nil, doCallOptions{})
		return err
	case channelOneStrm:
		body := onestrmAccountBody(cr, cr.OneStrmSDKAccount, cr.OneStrmOAuthState)
		_, _, err := c.doPhysical(ctx, http.MethodPost, "/api/onestrm/oauth/revoke", body, doCallOptions{})
		return err
	default:
		return nil
	}
}

func (c *re0Client) relogin(ctx context.Context) error {
	switch c.mode {
	case channelSymedia:
		c.resetSession()
		_, err := c.ProxyStatus(ctx)
		return err
	case channelNextEmby, channelCMS, channelEmbyPulse:
		if strings.TrimSpace(c.getCreds().RefreshToken) != "" {
			return c.RefreshToken(ctx, "")
		}
		_, err := c.GetMe(ctx)
		return err
	default:
		_, err := c.ProxyStatus(ctx)
		return err
	}
}
