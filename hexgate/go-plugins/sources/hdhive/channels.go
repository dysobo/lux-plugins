package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// channelMode 表示影巢（RE0 / HDHive）的 7 条中转渠道。
type channelMode string

const (
	channelNextEmby    channelMode = "nextemby"
	channelSymedia     channelMode = "symedia"
	channelCMS         channelMode = "cms"
	channelEmbyToolkit channelMode = "embytoolkit"
	channelOneStrm     channelMode = "onestrm"
	channelTGTO123     channelMode = "tgto123"
	channelEmbyPulse   channelMode = "embypulse"
)

var allChannelModes = []channelMode{
	channelSymedia,
	channelNextEmby,
	channelEmbyPulse,
	channelTGTO123,
	channelEmbyToolkit,
	channelOneStrm,
	channelCMS,
}

// 7 条渠道的默认参数（与官方 re0-channels-bundle/channels.json 对齐）。
const (
	// Channel N: NextEmby
	defaultNextEmbyBaseURL  = "https://hdhive.nextemby.com"
	defaultNextEmbyLoginURL = "https://hdhive.nextemby.com/login"
	defaultNextEmbyAPIKey   = "2982528f3cba4c430ce45831b36309d2"
	nextEmbyUserAgent       = "Mozilla/5.0"

	// Channel S: Symedia（常量 defaultSymediaProxyBaseURL / defaultSymediaProxySecret 定义在 symedia_proxy.go）
	symediaProxyUserAgent = "python-requests/2.32.3"

	// Channel C: CMS
	defaultCMSBaseURL   = "https://authx.771885.xyz"
	cmsAPIPathPrefix    = "/api/hdhive"
	cmsAuthorizeBaseURL = "https://re0.me"
	cmsClientID         = "app_6e3ea0f056ec3ef20b9ccdf1"
	cmsOAuthScope       = "meta query unlock write vip"
	cmsProxyUserAgent   = "hdhive-openapi-python/1.0"

	// Channel E: EmbyToolkit
	defaultEmbyToolkitBaseURL = "https://hdhive.55565576.xyz"
	embyToolkitUserAgent      = "python-requests/2.34.2"

	// Channel O: OneStrm
	defaultOneStrmBaseURL = "https://hdvide.onestrm.cn"
	oneStrmProjectID      = "onestrm-main"
	oneStrmProjectSecret  = "KY13IPqmXmRlkR_oIh7AHyNmm8ceYdGWgy3okAdRgLKizqQPtoF9vOr9PiQUtbDj"
	oneStrmClientVersion  = "2.2"
	oneStrmUserAgent      = "OneStrmClient/2.2"
	oneStrmOAuthScope     = "meta query unlock write vip"

	// Channel T: TGTO123
	defaultTGTO123BaseURL = "https://re0.tgtodrive.top"
	tgto123UserAgent      = "TgtoDrive-RE0-Client/1.0"
	tgto123SecretXORMask  = 0x23

	// Channel P: EmbyPulse
	defaultEmbyPulseBaseURL       = "https://hdhive-api.802313.xyz"
	embyPulseAuthorizeURL         = "https://re0.me/openapi/authorize"
	embyPulseClientID             = "app_1d7fb7ff311e6128ee1a8e3d"
	embyPulseOAuthScope           = "meta query unlock write vip"
	embyPulseRelayCallbackPath    = "/hdhive/callback"
	embyPulseRequiredCallbackPath = "/api/plugins/hdhive/oauth/callback"
	embyPulseUserAgent            = "python-requests/2.32.3"

	defaultRateLimitCooldownSec = 300
	defaultUnlockMinGap         = 5 * time.Second
	defaultSafeUnlocksPerMin    = 3
	maxChannelBodyBytes         = 4 << 20
)

var tgto123SecretFragments = [4]string{
	"RxcWdEBoTHlTFUdIGkF7aFNrZA5OTQ",
	"R3tqZmRLVkQQFUURE0l6TBZJdEZWbw",
	"FG5vZmpqekJVdmRmTnNrcFtgUnUUUw",
	"YWBpEFNsUREXUmJ3G01WGkFWfGI",
}

func parseChannelMode(raw string) channelMode {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.NewReplacer("-", "_", " ", "").Replace(s)
	switch s {
	case "", "s", "渠道s", "symedia", "symedia_proxy", "openproxy":
		return channelSymedia
	case "n", "渠道n", "nextemby", "next_emby", "nextemby_relay", "relay":
		return channelNextEmby
	case "c", "渠道c", "cms", "cms_proxy":
		return channelCMS
	case "e", "渠道e", "etk", "embytoolkit", "emby_toolkit", "embytoolkit_relay", "emby_toolkit_relay":
		return channelEmbyToolkit
	case "o", "渠道o", "onestrm", "one_strm", "onestrm_relay", "one_strm_relay":
		return channelOneStrm
	case "t", "渠道t", "tgto123", "tgto123_relay", "tgtodrive":
		return channelTGTO123
	case "p", "渠道p", "embypulse", "emby_pulse", "embypulse_relay", "emby_pulse_relay":
		return channelEmbyPulse
	default:
		return channelSymedia
	}
}

func isValidChannelMode(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return true
	}
	s = strings.NewReplacer("-", "_", " ", "").Replace(s)
	switch s {
	case "s", "渠道s", "symedia", "symedia_proxy", "openproxy",
		"n", "渠道n", "nextemby", "next_emby", "nextemby_relay", "relay",
		"c", "渠道c", "cms", "cms_proxy",
		"e", "渠道e", "etk", "embytoolkit", "emby_toolkit", "embytoolkit_relay", "emby_toolkit_relay",
		"o", "渠道o", "onestrm", "one_strm", "onestrm_relay", "one_strm_relay",
		"t", "渠道t", "tgto123", "tgto123_relay", "tgtodrive",
		"p", "渠道p", "embypulse", "emby_pulse", "embypulse_relay", "emby_pulse_relay":
		return true
	default:
		return false
	}
}

func (m channelMode) defaultBaseURL() string {
	switch m {
	case channelNextEmby:
		return defaultNextEmbyBaseURL
	case channelSymedia:
		return defaultSymediaProxyBaseURL
	case channelCMS:
		return defaultCMSBaseURL
	case channelEmbyToolkit:
		return defaultEmbyToolkitBaseURL
	case channelOneStrm:
		return defaultOneStrmBaseURL
	case channelTGTO123:
		return defaultTGTO123BaseURL
	case channelEmbyPulse:
		return defaultEmbyPulseBaseURL
	default:
		return defaultSymediaProxyBaseURL
	}
}

func (m channelMode) displayName() string {
	switch m {
	case channelNextEmby:
		return "NextEmby 中转 (n)"
	case channelSymedia:
		return "Symedia 代理 (s)"
	case channelCMS:
		return "CMS 中转 (c)"
	case channelEmbyToolkit:
		return "EmbyToolkit 中转 (e)"
	case channelOneStrm:
		return "OneStrm 中转 (o)"
	case channelTGTO123:
		return "TGTO123 中转 (t)"
	case channelEmbyPulse:
		return "EmbyPulse 中转 (p)"
	default:
		return "Symedia 代理 (s)"
	}
}

func (m channelMode) shortCode() string {
	switch m {
	case channelNextEmby:
		return "n"
	case channelSymedia:
		return "s"
	case channelCMS:
		return "c"
	case channelEmbyToolkit:
		return "e"
	case channelOneStrm:
		return "o"
	case channelTGTO123:
		return "t"
	case channelEmbyPulse:
		return "p"
	default:
		return "s"
	}
}

func (m channelMode) tokenBacked() bool {
	return m == channelNextEmby || m == channelCMS || m == channelEmbyPulse
}

func (m channelMode) usesOAuthCallback() bool {
	return m == channelNextEmby || m == channelSymedia || m == channelCMS || m == channelOneStrm || m == channelEmbyPulse
}

func (m channelMode) isExternalRelayOAuth() bool {
	return m == channelEmbyToolkit || m == channelTGTO123
}

func (m channelMode) supportsShareDetail() bool {
	return m == channelNextEmby || m == channelSymedia || m == channelTGTO123 || m == channelEmbyPulse
}

func (m channelMode) supportsWeeklyQuota() bool {
	return m == channelNextEmby || m == channelSymedia || m == channelEmbyPulse
}

func (m channelMode) supportsVIPEntitlements() bool {
	return m == channelEmbyToolkit || m == channelOneStrm
}

func (m channelMode) supportsQuotaEndpoint() bool {
	return m != channelCMS
}

func (m channelMode) supportsRevoke() bool {
	return m == channelNextEmby || m == channelEmbyToolkit || m == channelOneStrm
}

// ── RFC 3986 Query 编码与通用随机辅助 ───────────────────────────────────────

func percentEncodeQuery(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func appendQueryParam(rawURL, key, value string) string {
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + percentEncodeQuery(key) + "=" + percentEncodeQuery(value)
}

func randomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func hmacSHA256Hex(key, msg []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func validateSymediaBaseURL(raw string) error {
	u, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("Symedia 代理地址无效: %s", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return nil
	}
	if scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("Symedia 代理地址必须使用 https://（当前为 %s）", raw)
}

// ── 渠道 S（Symedia）协议原语 ────────────────────────────────────────────────

func symediaSessionKey(secret, clientNonce, serverNonce string) []byte {
	salt := []byte("hdhive-openproxy-session:" + clientNonce + ":" + serverNonce)
	return symediaHKDFSHA256([]byte(secret), salt, []byte("hdhive-openproxy-session-key"), 32)
}

func symediaRequestSignature(sessionKey []byte, method, pathAndQuery, sessionID string, seq int, bodyHash, proxyUserKey string) string {
	msg := strings.Join([]string{
		strings.ToUpper(method),
		pathAndQuery,
		sessionID,
		strconv.Itoa(seq),
		bodyHash,
		strings.TrimSpace(proxyUserKey),
	}, "\n")
	return hmacSHA256Hex(sessionKey, []byte(msg))
}

func symediaMapOpenAPIPath(userID, proxyUserKey, logicalPath string) (string, error) {
	uid := strings.TrimSpace(userID)
	ukey := strings.TrimSpace(proxyUserKey)
	if uid == "" || ukey == "" {
		return "", &openAPIError{
			Status:     http.StatusUnauthorized,
			Code:       "proxy_user_missing",
			ErrorClass: "credential_invalid",
			Message:    "缺少 Symedia 代理 userid 或 proxy_user_key，请先完成授权",
		}
	}
	if !strings.HasPrefix(logicalPath, "/api/open/") {
		return "", &openAPIError{
			Status:     http.StatusBadRequest,
			Code:       "scope_not_allowed",
			ErrorClass: "scope_not_allowed",
			Message:    "不支持的逻辑路径: " + logicalPath,
		}
	}
	suffix := strings.TrimPrefix(logicalPath, "/api/open")
	return "/api/v1/open/" + neturl.PathEscape(uid) + suffix, nil
}

// symediaLooksLikeProxyAuthError 按官方规范仅匹配代理签名/会话错误，避免业务 403（如 VIP_REQUIRED）误触发重握手。
func symediaLooksLikeProxyAuthError(raw []byte) bool {
	var obj map[string]any
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for _, k := range []string{"message", "description", "code"} {
		s := strings.ToLower(toStr(obj[k]))
		if s == "" {
			continue
		}
		if strings.Contains(s, "密钥错误") ||
			strings.Contains(s, "签名") ||
			strings.Contains(s, "缺少必要请求头") ||
			strings.Contains(s, "session") ||
			strings.Contains(s, "signature") {
			return true
		}
	}
	return false
}

// ── 渠道 T（TGTO123）分片解码与规范串签名原语 ────────────────────────────────

func tgto123DecodeSecret() ([]byte, error) {
	out := make([]byte, 0, 96)
	for _, frag := range tgto123SecretFragments {
		raw, err := base64.RawURLEncoding.DecodeString(frag)
		if err != nil {
			zeroBytes(out)
			return nil, fmt.Errorf("tgto123 secret fragment decode: %w", err)
		}
		for i := range raw {
			raw[i] ^= tgto123SecretXORMask
		}
		out = append(out, raw...)
		zeroBytes(raw)
	}
	return out, nil
}

func tgto123CanonicalQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for _, seg := range strings.Split(rawQuery, "&") {
		if seg == "" {
			continue
		}
		kRaw, vRaw, hasEq := strings.Cut(seg, "=")
		k, err := neturl.QueryUnescape(kRaw)
		if err != nil {
			k = kRaw
		}
		v := ""
		if hasEq {
			v, err = neturl.QueryUnescape(vRaw)
			if err != nil {
				v = vRaw
			}
		}
		pairs = append(pairs, kv{k: k, v: v})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = percentEncodeQuery(p.k) + "=" + percentEncodeQuery(p.v)
	}
	return strings.Join(parts, "&")
}

func tgto123CanonicalRequest(method, pathAndQuery, installID, timestamp, nonce string, body []byte) string {
	withoutFrag, _, _ := strings.Cut(pathAndQuery, "#")
	rawPath, rawQuery, hasQ := strings.Cut(withoutFrag, "?")
	canonicalPath := strings.TrimRight(rawPath, "/")
	if canonicalPath == "" {
		canonicalPath = "/"
	}
	canonicalQuery := ""
	if hasQ {
		canonicalQuery = tgto123CanonicalQueryString(rawQuery)
	}
	bodyHash := sha256Hex(body)
	return strings.Join([]string{
		strings.ToUpper(method),
		canonicalPath,
		canonicalQuery,
		installID,
		timestamp,
		nonce,
		bodyHash,
	}, "\n")
}

func tgto123SignCanonical(canonical string) (string, error) {
	secret, err := tgto123DecodeSecret()
	if err != nil {
		return "", err
	}
	defer zeroBytes(secret)
	return hmacSHA256Hex(secret, []byte(canonical)), nil
}

func tgto123StartOAuthURL(existingInstallID, baseURL string, nowSecs int64, nonce string) (installID, openURL string, err error) {
	installID = strings.TrimSpace(existingInstallID)
	if installID == "" {
		tok, tErr := symediaTokenURLSafe(48)
		if tErr != nil {
			return "", "", tErr
		}
		installID = "inst_" + tok
	}
	if nowSecs <= 0 {
		nowSecs = time.Now().Unix()
	}
	ts := strconv.FormatInt(nowSecs, 10)
	nc := strings.TrimSpace(nonce)
	if nc == "" {
		nc, err = symediaTokenURLSafe(16)
		if err != nil {
			return "", "", err
		}
	}
	query := "install_id=" + percentEncodeQuery(installID) +
		"&nonce=" + percentEncodeQuery(nc) +
		"&ts=" + percentEncodeQuery(ts)
	canonical := tgto123CanonicalRequest(http.MethodGet, "/auth/start?"+query, installID, ts, nc, nil)
	sig, err := tgto123SignCanonical(canonical)
	if err != nil {
		return "", "", err
	}
	effBase := strings.TrimRight(firstNonEmptyString(baseURL, defaultTGTO123BaseURL), "/")
	return installID, effBase + "/auth/start?" + query + "&sig=" + percentEncodeQuery(sig), nil
}

func parseResourceLogicalPath(logicalPath string) (mediaType, tmdbID string, ok bool) {
	pathOnly, _, _ := strings.Cut(logicalPath, "?")
	const prefix = "/api/open/resources/"
	if !strings.HasPrefix(pathOnly, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(pathOnly, prefix)
	mt, id, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || (mt != "movie" && mt != "tv") || id == "" {
		return "", "", false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < '0' || id[i] > '9' {
			return "", "", false
		}
	}
	return mt, id, true
}

func validateShareSlug(slug string) bool {
	if slug == "" || strings.Contains(slug, "..") || strings.ContainsAny(slug, "/?# \t\r\n") {
		return false
	}
	for i := 0; i < len(slug); i++ {
		if slug[i] < 32 {
			return false
		}
	}
	return true
}

func tgto123MapOpenAPIPath(installID, method, logicalPath string) (string, error) {
	if strings.TrimSpace(installID) == "" {
		return "", &openAPIError{Status: http.StatusUnauthorized, Code: "credential_invalid", ErrorClass: "credential_invalid", Message: "缺少 TGTO123 install_id，请先完成授权"}
	}
	pathOnly, _, _ := strings.Cut(logicalPath, "?")
	m := strings.ToUpper(method)
	switch {
	case m == http.MethodGet && pathOnly == "/api/open/ping":
		return "/api/ping", nil
	case m == http.MethodGet && pathOnly == "/api/open/me":
		return "/api/me", nil
	case m == http.MethodGet && pathOnly == "/api/open/quota":
		return "/api/quota", nil
	case m == http.MethodGet && pathOnly == "/api/open/usage/today":
		return "/api/usage/today", nil
	case m == http.MethodPost && pathOnly == "/api/open/resources/unlock":
		return "/api/resources/unlock", nil
	case m == http.MethodPost && pathOnly == "/api/open/checkin":
		return "/api/checkin", nil
	}
	if mt, id, ok := parseResourceLogicalPath(pathOnly); m == http.MethodGet && ok {
		return "/api/resources/" + mt + "/" + id, nil
	}
	if m == http.MethodGet && strings.HasPrefix(pathOnly, "/api/open/shares/") {
		slug := strings.Trim(strings.TrimPrefix(pathOnly, "/api/open/shares/"), "/")
		if !validateShareSlug(slug) {
			return "", &openAPIError{Status: http.StatusBadRequest, Code: "schema_changed", ErrorClass: "schema_changed", Message: "无效的资源 slug"}
		}
		return "/api/shares/" + slug, nil
	}
	return "", &openAPIError{Status: http.StatusNotImplemented, Code: "scope_not_allowed", ErrorClass: "scope_not_allowed", Message: "TGTO123 渠道不支持路径: " + pathOnly}
}

// ── 渠道 O（OneStrm）HMAC 签名与请求体原语 ──────────────────────────────────

func onestrmAccountBody(creds ChannelCredentials, sdkAccountID, oauthState string) map[string]any {
	id := strings.TrimSpace(sdkAccountID)
	body := map[string]any{
		"sdk_account_id": id,
	}
	if st := strings.TrimSpace(oauthState); st != "" {
		body["oauth_state"] = st
	}
	if creds.AccessToken != "" || creds.RefreshToken != "" {
		oauth := map[string]any{"sdk_account_id": id}
		if creds.AccessToken != "" {
			oauth["access_token"] = creds.AccessToken
		}
		if creds.RefreshToken != "" {
			oauth["refresh_token"] = creds.RefreshToken
		}
		body["oauth"] = oauth
	}
	return body
}

func onestrmBuildHeaders(path string, body []byte, nowSecs int64, nonce string) (http.Header, error) {
	if nowSecs <= 0 {
		nowSecs = time.Now().Unix()
	}
	ts := strconv.FormatInt(nowSecs, 10)
	nc := strings.TrimSpace(nonce)
	if nc == "" {
		var err error
		nc, err = randomHexBytes(16)
		if err != nil {
			return nil, err
		}
	}
	digest := sha256Hex(body)
	canonical := strings.Join([]string{
		http.MethodPost,
		path,
		oneStrmProjectID,
		ts,
		nc,
		digest,
	}, "\n")
	sig := hmacSHA256Hex([]byte(oneStrmProjectSecret), []byte(canonical))
	h := make(http.Header)
	h.Set("Accept", "application/json, text/plain, */*")
	h.Set("Content-Type", "application/json")
	h.Set("User-Agent", oneStrmUserAgent)
	h.Set("Referer", oneStrmUserAgent)
	h.Set("x-client-version", oneStrmClientVersion)
	h.Set("x-onestrm-project", oneStrmProjectID)
	h.Set("x-onestrm-timestamp", ts)
	h.Set("x-onestrm-nonce", nc)
	h.Set("x-onestrm-body-sha256", digest)
	h.Set("x-onestrm-signature", sig)
	return h, nil
}

func onestrmIsAuthorized(data any) bool {
	check := func(v any) bool {
		m, ok := v.(map[string]any)
		if !ok || m == nil {
			return false
		}
		if b, ok := asOptBool(m["authorized"]); ok && b {
			return true
		}
		if b, ok := asOptBool(m["has_access_token"]); ok && b {
			return true
		}
		if tok := strings.TrimSpace(toStr(m["access_token"])); tok != "" {
			return true
		}
		for _, k := range []string{"status", "oauth_status"} {
			if strings.EqualFold(strings.TrimSpace(toStr(m[k])), "authorized") {
				return true
			}
		}
		return false
	}
	if check(data) {
		return true
	}
	if m, ok := data.(map[string]any); ok {
		return check(m["account"]) || check(m["oauth"])
	}
	return false
}

// ── 渠道 P（EmbyPulse）校验与直连 Authorize URL 构造 ─────────────────────────

func validateEmbyPulseCallbackURL(callbackURL, customBaseURL string) error {
	u, err := neturl.Parse(strings.TrimSpace(callbackURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("EmbyPulse OAuth 回调地址无效: %s", callbackURL)
	}
	effectiveBase := strings.TrimRight(firstNonEmptyString(customBaseURL, defaultEmbyPulseBaseURL), "/")
	if effectiveBase == defaultEmbyPulseBaseURL && u.Path != embyPulseRequiredCallbackPath {
		return fmt.Errorf("EmbyPulse 官方中转要求回调路径必须严格为 %s（当前为 %s）", embyPulseRequiredCallbackPath, u.Path)
	}
	return nil
}

func buildDirectAuthorizeURL(mode channelMode, callbackURL, state, customBaseURL, relayRedirectURI string) (string, error) {
	switch mode {
	case channelNextEmby:
		target := strings.TrimRight(strings.TrimSpace(callbackURL), "/")
		if strings.TrimSpace(state) != "" && !strings.HasSuffix(target, "/"+strings.TrimSpace(state)) {
			target = target + "/" + strings.TrimSpace(state)
		}
		loginBase := defaultNextEmbyLoginURL
		if b := strings.TrimRight(strings.TrimSpace(customBaseURL), "/"); b != "" {
			loginBase = b + "/login"
		}
		return appendQueryParam(loginBase, "target_url", target), nil

	case channelCMS:
		return cmsAuthorizeBaseURL + "/openapi/authorize" +
			"?client_id=" + percentEncodeQuery(cmsClientID) +
			"&redirect_uri=" + percentEncodeQuery(strings.TrimSpace(callbackURL)) +
			"&state=" + percentEncodeQuery(strings.TrimSpace(state)) +
			"&response_mode=redirect" +
			"&scope=" + percentEncodeQuery(cmsOAuthScope), nil

	case channelEmbyPulse:
		effBase := strings.TrimRight(firstNonEmptyString(customBaseURL, defaultEmbyPulseBaseURL), "/")
		redir := strings.TrimSpace(relayRedirectURI)
		if redir == "" {
			redir = effBase + embyPulseRelayCallbackPath
		}
		return embyPulseAuthorizeURL +
			"?client_id=" + percentEncodeQuery(embyPulseClientID) +
			"&redirect_uri=" + percentEncodeQuery(redir) +
			"&scope=" + percentEncodeQuery(embyPulseOAuthScope) +
			"&state=" + percentEncodeQuery(strings.TrimSpace(state)) +
			"&response_mode=redirect", nil

	default:
		return "", fmt.Errorf("渠道 %s 需要先请求中转站或使用专用授权接口", mode)
	}
}

// ── 统一响应信封解码、错误分类与冷却提取 ────────────────────────────────────

func asOptBool(v any) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case int:
		if t == 1 {
			return true, true
		}
		if t == 0 {
			return false, true
		}
	case float64:
		if t == 1 {
			return true, true
		}
		if t == 0 {
			return false, true
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true", "yes", "on", "1":
			return true, true
		case "false", "no", "off", "0":
			return false, true
		}
	}
	return false, false
}

func classifyChannelErrorCode(code string, status int) string {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "OPENAPI_REFRESH_REQUIRED":
		return "refresh_required"
	case "OPENAPI_REAUTH_REQUIRED":
		return "reauth_required"
	case "MISSING_API_KEY", "INVALID_API_KEY", "DISABLED_API_KEY", "EXPIRED_API_KEY",
		"INVALID_OPENAPI_USER_TOKEN", "OPENAPI_USER_REQUIRED":
		return "credential_invalid"
	case "USER_BLOCKED", "ACCOUNT_BLOCKED", "USER_BANNED", "ACCOUNT_BANNED":
		return "account_blocked"
	case "IP_NOT_ALLOWED", "IP_BLOCKED":
		return "ip_restricted"
	case "RISK_BLOCKED":
		return "risk_blocked"
	case "SCOPE_NOT_ALLOWED", "USER_SCOPE_NOT_ALLOWED", "USER_TIER_NOT_ALLOWED":
		return "scope_not_allowed"
	case "VIP_REQUIRED":
		return "vip_required"
	case "GLOBAL_RATE_LIMIT_EXCEEDED", "APP_RATE_LIMIT_EXCEEDED",
		"USER_RATE_LIMIT_EXCEEDED", "RATE_LIMIT_EXCEEDED", "IP_COUNT_EXCEEDED":
		return "rate_limited"
	case "OPENAPI_COOLDOWN":
		return "cooldown"
	case "INSUFFICIENT_POINTS":
		return "insufficient_points"
	case "INVALID_CALLBACK_URL":
		return "invalid_callback_url"
	}
	switch {
	case status == http.StatusBadRequest:
		return "invalid_request"
	case status == http.StatusUnauthorized:
		return "credential_invalid"
	case status == http.StatusPaymentRequired:
		return "insufficient_points"
	case status == http.StatusForbidden:
		return "scope_not_allowed"
	case status == http.StatusNotFound:
		return "not_found"
	case status == http.StatusTooManyRequests:
		return "rate_limited"
	case status == http.StatusGatewayTimeout:
		return "timeout"
	case status >= 500:
		return "server"
	default:
		return "unknown"
	}
}

var reRetryAfterText = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9])(\d+)\s*(秒|分钟|seconds?|secs?|s|minutes?|mins?|min)(?:$|[^A-Za-z0-9])`)

func extractRetryAfterFromText(text string) int {
	m := reRetryAfterText.FindStringSubmatch(text)
	if len(m) < 3 {
		return 0
	}
	val, err := strconv.Atoi(m[1])
	if err != nil || val <= 0 {
		return 0
	}
	unit := strings.ToLower(m[2])
	if unit == "分钟" || unit == "minute" || unit == "minutes" || unit == "min" || unit == "mins" {
		return val * 60
	}
	return val
}

func parseRetryAfterHeader(h http.Header) int {
	if h == nil {
		return 0
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if n, err := strconv.Atoi(raw); err == nil && n > 0 {
		return n
	}
	if tm, err := http.ParseTime(raw); err == nil {
		sec := int(time.Until(tm).Seconds())
		if sec > 0 {
			return sec
		}
	}
	return 0
}

// decodeChannelResponse 对 7 条渠道响应进行统一信封解包与错误分类。
// 返回解包后的 JSON 数据、顶层 message（若有）以及结构化 *openAPIError。
func decodeChannelResponse(mode channelMode, status int, rawBody []byte, retryAfterHeader int, checkin bool) (json.RawMessage, string, error) {
	if len(rawBody) > maxChannelBodyBytes {
		return nil, "", &openAPIError{
			Status:     status,
			Code:       "schema_changed",
			ErrorClass: "schema_changed",
			Message:    "上游响应体过大",
		}
	}
	var envelope map[string]any
	if err := json.Unmarshal(rawBody, &envelope); err != nil || envelope == nil {
		cls := "schema_changed"
		if status >= 400 {
			cls = classifyChannelErrorCode("", status)
		}
		retry := retryAfterHeader
		if retry <= 0 && (cls == "rate_limited" || cls == "cooldown") {
			retry = defaultRateLimitCooldownSec
		}
		return nil, "", &openAPIError{
			Status:            status,
			Code:              cls,
			ErrorClass:        cls,
			Message:           truncateForError(rawBody, 200),
			RetryAfterSeconds: retry,
		}
	}

	code := ""
	switch rc := envelope["code"].(type) {
	case string:
		code = strings.ToUpper(strings.TrimSpace(rc))
	case float64:
		if mode != channelNextEmby && mode != channelSymedia {
			code = strconv.Itoa(int(rc))
		}
	}
	codeSuccess := code == "" || code == "0" || code == "200" || code == "OK" || code == "SUCCESS"
	var success bool
	if sb, ok := envelope["success"].(bool); ok {
		success = sb
	} else {
		success = status < 400 && (mode == channelNextEmby || mode == channelSymedia || mode == channelTGTO123 || codeSuccess)
	}

	dataVal, hasData := envelope["data"]
	if (!hasData || dataVal == nil) && mode != channelNextEmby && mode != channelSymedia && mode != channelTGTO123 {
		if rv, ok := envelope["result"]; ok && rv != nil {
			dataVal = rv
			hasData = true
		}
	}
	dataMap, _ := dataVal.(map[string]any)
	topMsg := toStr(envelope["message"])
	alreadyCheckedIn := false
	if checkin {
		if dataMap != nil {
			if b, ok := asOptBool(dataMap["checked_in_today"]); ok && b {
				alreadyCheckedIn = true
			}
		}
		if strings.Contains(topMsg, "已签到") || strings.Contains(strings.ToLower(topMsg), "already") {
			alreadyCheckedIn = true
		}
	}

	if (status >= 400 || !success) && !alreadyCheckedIn {
		blocked := false
		for _, src := range []map[string]any{envelope, dataMap} {
			if src == nil {
				continue
			}
			for _, k := range []string{"is_blocked", "blocked"} {
				if b, ok := asOptBool(src[k]); ok && b {
					blocked = true
					break
				}
			}
		}
		var errClass string
		switch {
		case blocked:
			errClass = "account_blocked"
		case mode == channelTGTO123 && code == "AUTH_REQUIRED":
			errClass = "reauth_required"
		case mode == channelEmbyPulse && status == http.StatusUnauthorized && (code == "OPENAPI_REFRESH_REQUIRED" || code == "UNAUTHORIZED" || code == "TOKEN_EXPIRED"):
			errClass = "refresh_required"
		default:
			errClass = classifyChannelErrorCode(code, status)
		}

		retry := retryAfterHeader
		if retry <= 0 {
			for _, src := range []map[string]any{envelope, dataMap} {
				if src == nil {
					continue
				}
				for _, k := range []string{"retry_after_seconds", "retry_after", "retryAfterSeconds", "retryAfter"} {
					if v := toInt(src[k]); v > 0 {
						retry = v
						break
					}
				}
				if retry > 0 {
					break
				}
			}
		}
		if retry <= 0 {
			for _, src := range []map[string]any{envelope, dataMap} {
				if src == nil {
					continue
				}
				for _, k := range []string{"message", "description", "detail", "error_description"} {
					if s := toStr(src[k]); s != "" {
						if r := extractRetryAfterFromText(s); r > 0 {
							retry = r
							break
						}
					}
				}
				if retry > 0 {
					break
				}
			}
		}
		if retry <= 0 && (errClass == "rate_limited" || errClass == "cooldown") {
			retry = defaultRateLimitCooldownSec
		}

		limitScope := toStr(envelope["limit_scope"])
		if limitScope != "global" && limitScope != "app" && limitScope != "user" {
			switch code {
			case "GLOBAL_RATE_LIMIT_EXCEEDED":
				limitScope = "global"
			case "APP_RATE_LIMIT_EXCEEDED":
				limitScope = "app"
			default:
				limitScope = "user"
			}
		}
		msg := ""
		for _, src := range []map[string]any{envelope, dataMap} {
			if src == nil {
				continue
			}
			for _, k := range []string{"message", "description", "error_description", "detail", "error"} {
				if s := strings.TrimSpace(toStr(src[k])); s != "" {
					if len(s) > 200 {
						s = s[:200]
					}
					msg = s
					break
				}
			}
			if msg != "" {
				break
			}
		}
		if msg == "" {
			msg = truncateForError(rawBody, 200)
		}
		return nil, topMsg, &openAPIError{
			Status:            status,
			Code:              firstNonEmptyString(code, errClass),
			ErrorClass:        errClass,
			Message:           msg,
			RetryAfterSeconds: retry,
			LimitScope:        limitScope,
		}
	}

	if checkin && alreadyCheckedIn {
		if dataMap == nil {
			dataMap = map[string]any{"checked_in": false}
		} else {
			cloned := make(map[string]any, len(dataMap)+2)
			for k, v := range dataMap {
				cloned[k] = v
			}
			if _, exists := cloned["checked_in"]; !exists {
				cloned["checked_in"] = false
			}
			if topMsg != "" {
				if _, exists := cloned["message"]; !exists {
					cloned["message"] = topMsg
				}
			}
			dataMap = cloned
		}
		dataVal = dataMap
	}

	metaKeys := map[string]bool{
		"success": true, "code": true, "message": true,
		"description": true, "meta": true, "data": true, "result": true,
	}

	switch mode {
	case channelNextEmby, channelSymedia:
		if dataVal == nil {
			fields := map[string]any{}
			for _, k := range []string{"authorize_url", "authorization_url", "url", "state"} {
				if v, ok := envelope[k]; ok {
					fields[k] = v
				}
			}
			if len(fields) > 0 {
				dataVal = fields
			}
		}
	case channelEmbyPulse:
		if dataVal == nil {
			fields := map[string]any{}
			for k, v := range envelope {
				if !metaKeys[k] {
					fields[k] = v
				}
			}
			if len(fields) > 0 {
				dataVal = fields
			}
		}
	case channelEmbyToolkit, channelTGTO123:
		// 保留顶层字段（如 /api/token/status 的 has_access_token / auth_required），但绝不覆盖 array 列表！
		if dataVal == nil || dataMap != nil {
			fields := map[string]any{}
			for k, v := range envelope {
				if !metaKeys[k] {
					fields[k] = v
				}
			}
			for k, v := range dataMap {
				fields[k] = v
			}
			if len(fields) > 0 {
				dataVal = fields
			}
		}
	case channelOneStrm:
		if dataVal == nil {
			fields := map[string]any{}
			for k, v := range envelope {
				if k != "success" && k != "code" && k != "message" && k != "description" && k != "meta" {
					fields[k] = v
				}
			}
			dataVal = fields
			dataMap = fields
		}
		if dm, ok := dataVal.(map[string]any); ok && dm != nil {
			cloned := make(map[string]any, len(dm)+8)
			for k, v := range dm {
				cloned[k] = v
			}
			for _, nestedKey := range []string{"oauth", "account", "user", "me"} {
				if sub, ok := cloned[nestedKey].(map[string]any); ok {
					for nk, nv := range sub {
						if _, exists := cloned[nk]; !exists {
							cloned[nk] = nv
						}
					}
				}
			}
			if respObj, ok := cloned["response"].(map[string]any); ok && respObj != nil {
				if b, ok := respObj["success"].(bool); ok && !b {
					ncode := strings.ToUpper(strings.TrimSpace(toStr(respObj["code"])))
					nstatus := toInt(respObj["status"])
					if nstatus <= 0 {
						nstatus = status
					}
					ncls := classifyChannelErrorCode(ncode, nstatus)
					return nil, topMsg, &openAPIError{
						Status:     nstatus,
						Code:       firstNonEmptyString(ncode, ncls),
						ErrorClass: ncls,
						Message:    firstNonEmptyString(toStr(respObj["message"]), toStr(respObj["description"]), "OneStrm 嵌套响应失败"),
					}
				}
				if innerData, exists := respObj["data"]; exists {
					dataVal = innerData
				} else {
					dataVal = respObj
				}
			} else {
				dataVal = cloned
			}
		}
	}

	if dataVal == nil {
		return json.RawMessage("null"), topMsg, nil
	}
	out, err := json.Marshal(dataVal)
	if err != nil {
		return nil, topMsg, err
	}
	return bytes.TrimSpace(out), topMsg, nil
}
