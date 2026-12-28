package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"time"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

const (
	hdhiveOAuthFlowID     = "symedia_oauth"
	hdhiveOAuthSessionTTL = 10 * time.Minute
	hdhiveOAuthKeepDone   = 5 * time.Minute
)

var (
	_ vfsplugin.AuthFlowProvider     = (*HdhivePlugin)(nil)
	_ vfsplugin.PluginActionExecutor = (*HdhivePlugin)(nil)
)

type hdhiveOAuthSession struct {
	id                 string
	instanceID         string
	channel            channelMode
	channelBaseURL     string
	proxyBaseURL       string
	proxySecret        string
	apiKey             string
	siteBaseURL        string
	proxyURL           string
	insecureTLS        bool
	callbackURL        string
	state              string
	relayRedirectURI   string
	etkInstanceID      string
	etkInstanceSecret  string
	tgto123InstallID   string
	onestrmSDKAccount  string
	onestrmOAuthState  string
	onestrmAccessToken string
	onestrmRefreshTok  string
	lastPollAt         time.Time

	status    string // pending | completed | expired | failed
	message   string
	result    map[string]any
	expiresAt time.Time
	doneAt    time.Time
}

func newOAuthSessionID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func buildOAuthCallbackURL(customCallback, callbackOrigin, sessionID string) (string, error) {
	customCallback = strings.TrimSpace(customCallback)
	callbackOrigin = strings.TrimSpace(callbackOrigin)
	if customCallback != "" {
		u, err := neturl.Parse(customCallback)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "OAuth 回调地址格式无效: %s", customCallback)
		}
		trimmedPath := strings.TrimRight(u.Path, "/")
		if strings.HasSuffix(trimmedPath, "/api/plugins/hdhive/oauth/callback") {
			u.Path = trimmedPath + "/" + neturl.PathEscape(sessionID)
		}
		return u.String(), nil
	}
	if callbackOrigin != "" {
		u, err := neturl.Parse(callbackOrigin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "回调来源地址格式无效: %s", callbackOrigin)
		}
		base := u.Scheme + "://" + u.Host
		return base + "/api/plugins/hdhive/oauth/callback/" + neturl.PathEscape(sessionID), nil
	}
	return "http://localhost:2084/api/plugins/hdhive/oauth/callback/" + neturl.PathEscape(sessionID), nil
}

// buildChannelCallbackURL 按各渠道协议要求构造回调 URL：
// - Symedia (s) / NextEmby (n)：带 /:session_id 子路径
// - CMS (c) / EmbyPulse (p) / OneStrm (o)：使用精确路径 /api/plugins/hdhive/oauth/callback（EmbyPulse 强制校验此路径）
// - EmbyToolkit (e) / TGTO123 (t)：免回调轮询，返回空字符串
func buildChannelCallbackURL(mode channelMode, customCallback, callbackOrigin, sessionID, customChannelBase string) (string, error) {
	switch mode {
	case channelEmbyToolkit, channelTGTO123:
		return "", nil
	case channelSymedia, channelNextEmby:
		return buildOAuthCallbackURL(customCallback, callbackOrigin, sessionID)
	default:
		customCallback = strings.TrimSpace(customCallback)
		callbackOrigin = strings.TrimSpace(callbackOrigin)
		var out string
		if customCallback != "" {
			u, err := neturl.Parse(customCallback)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "OAuth 回调地址格式无效: %s", customCallback)
			}
			trimmed := strings.TrimRight(u.Path, "/")
			if trimmed == embyPulseRequiredCallbackPath {
				u.Path = embyPulseRequiredCallbackPath
			}
			out = u.String()
		} else if callbackOrigin != "" {
			u, err := neturl.Parse(callbackOrigin)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "回调来源地址格式无效: %s", callbackOrigin)
			}
			out = u.Scheme + "://" + u.Host + embyPulseRequiredCallbackPath
		} else {
			out = "http://localhost:2084" + embyPulseRequiredCallbackPath
		}
		if mode == channelEmbyPulse {
			if err := validateEmbyPulseCallbackURL(out, customChannelBase); err != nil {
				return "", vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "%s", err.Error())
			}
		}
		return out, nil
	}
}

func newHdhiveHTTPClient(proxyRaw string, insecureTLS bool, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecureTLS {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	if proxyRaw = strings.TrimSpace(proxyRaw); proxyRaw != "" {
		switch strings.ToLower(proxyRaw) {
		case "direct", "none", "off":
			tr.Proxy = nil
		default:
			pu, err := neturl.Parse(proxyRaw)
			if err != nil || pu.Scheme == "" || pu.Host == "" {
				return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "代理地址格式无效（%q），请填写完整地址如 http://127.0.0.1:7890 或填 direct 强制直连", proxyRaw)
			}
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{Transport: tr, Timeout: timeout}, nil
}

func (p *HdhivePlugin) cleanupOAuthSessionsLocked(now time.Time) {
	for id, sess := range p.oauthSessions {
		if sess == nil {
			delete(p.oauthSessions, id)
			continue
		}
		if sess.status == "completed" {
			if !sess.doneAt.IsZero() && now.After(sess.doneAt.Add(hdhiveOAuthKeepDone)) {
				delete(p.oauthSessions, id)
			}
			continue
		}
		if now.After(sess.expiresAt.Add(hdhiveOAuthKeepDone)) {
			delete(p.oauthSessions, id)
		}
	}
}

func (p *HdhivePlugin) StartAuthFlow(ctx context.Context, flowID string, params map[string]any) (*vfsplugin.AuthStartResponse, error) {
	if strings.TrimSpace(flowID) != hdhiveOAuthFlowID {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的认证流程: %s", flowID)
	}
	rawChannel := extraString(params, "channel")
	if !isValidChannelMode(rawChannel) {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的影巢渠道: %s", rawChannel)
	}
	mode := parseChannelMode(rawChannel)

	sessionID, err := newOAuthSessionID()
	if err != nil {
		return nil, fmt.Errorf("生成授权会话失败: %w", err)
	}

	customChannelBase := extraString(params, "channel_base_url")
	proxyBase := extraString(params, "symedia_proxy_base_url")
	proxySecret := extraString(params, "symedia_proxy_secret")
	apiKey := extraString(params, "channel_api_key")
	siteBase := firstNonEmptyString(extraString(params, "base_url"), defaultBaseURL)
	proxyURL := extraString(params, "proxy_url")
	insecureTLS := extraBoolDefault(params, "insecure_tls", false)
	instanceID := extraString(params, "instance_id")

	effectiveBase := customChannelBase
	if mode == channelSymedia {
		effectiveBase = firstNonEmptyString(customChannelBase, proxyBase, defaultSymediaProxyBaseURL)
		if err := validateSymediaBaseURL(effectiveBase); err != nil {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "%s", err.Error())
		}
	} else if effectiveBase == "" {
		effectiveBase = mode.defaultBaseURL()
	}

	customCallback := firstNonEmptyString(
		extraString(params, "channel_callback_url"),
		extraString(params, "symedia_proxy_callback_url"),
		extraString(params, "callback_url"),
		extraString(params, "callback"),
	)
	callbackOrigin := extraString(params, "callback_origin")
	callbackURL, err := buildChannelCallbackURL(mode, customCallback, callbackOrigin, sessionID, customChannelBase)
	if err != nil {
		return nil, err
	}

	httpClient, err := newHdhiveHTTPClient(proxyURL, insecureTLS, 20*time.Second)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	sess := &hdhiveOAuthSession{
		id:             sessionID,
		instanceID:     instanceID,
		channel:        mode,
		channelBaseURL: effectiveBase,
		proxyBaseURL:   effectiveBase,
		proxySecret:    proxySecret,
		apiKey:         apiKey,
		siteBaseURL:    siteBase,
		proxyURL:       proxyURL,
		insecureTLS:    insecureTLS,
		callbackURL:    callbackURL,
		status:         "pending",
		expiresAt:      now.Add(hdhiveOAuthSessionTTL),
	}

	var authorizeURL string
	switch mode {
	case channelSymedia:
		cli := newSymediaProxyClient(effectiveBase, proxySecret, "", "", defaultUserAgent, httpClient, nil, 0)
		cli.siteBaseURL = siteBase
		defer cli.close()
		authURL, st, sErr := cli.startOAuth(ctx, callbackURL)
		if sErr != nil {
			return nil, sErr
		}
		authorizeURL = authURL
		sess.state = st
		sess.message = "点击「前往影巢授权」并确认，授权后会自动回传"

	case channelNextEmby:
		authURL, bErr := buildDirectAuthorizeURL(channelNextEmby, callbackURL, sessionID, customChannelBase, "")
		if bErr != nil {
			return nil, bErr
		}
		authorizeURL = authURL
		sess.state = sessionID
		sess.message = "点击「前往影巢授权」并确认（NextEmby 渠道），授权后会自动回传"

	case channelCMS:
		st, rErr := randomHexBytes(24)
		if rErr != nil {
			return nil, fmt.Errorf("生成 OAuth state 失败: %w", rErr)
		}
		authURL, bErr := buildDirectAuthorizeURL(channelCMS, callbackURL, st, customChannelBase, "")
		if bErr != nil {
			return nil, bErr
		}
		authorizeURL = authURL
		sess.state = st
		sess.message = "点击「前往影巢授权」并确认（CMS 渠道），授权后会自动回传"

	case channelEmbyPulse:
		cli := newRE0Client(re0ClientOptions{
			Mode:        channelEmbyPulse,
			BaseURL:     effectiveBase,
			SiteBaseURL: siteBase,
			HTTPClient:  httpClient,
		})
		defer cli.close()
		data, _, iErr := cli.doPhysical(ctx, http.MethodPost, "/hdhive/oauth/init", map[string]any{
			"callback_url": callbackURL,
		}, doCallOptions{omitAuthHeader: true, noRefreshReplay: true, skipGap: true})
		if iErr != nil {
			return nil, iErr
		}
		var m map[string]any
		if uErr := json.Unmarshal(data, &m); uErr != nil || m == nil {
			return nil, fmt.Errorf("EmbyPulse OAuth init 响应解析失败")
		}
		relayState := firstNonEmptyString(toStr(m["relay_state"]), toStr(m["state"]))
		if relayState == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "EmbyPulse OAuth init 响应缺少 relay_state")
		}
		relayRedirect := firstNonEmptyString(
			toStr(m["redirect_uri"]),
			strings.TrimRight(effectiveBase, "/")+embyPulseRelayCallbackPath,
		)
		authURL, bErr := buildDirectAuthorizeURL(channelEmbyPulse, "", relayState, effectiveBase, relayRedirect)
		if bErr != nil {
			return nil, bErr
		}
		authorizeURL = authURL
		sess.state = relayState
		sess.relayRedirectURI = relayRedirect
		sess.message = "点击「前往影巢授权」并确认（EmbyPulse 渠道），授权后会自动回传"

	case channelEmbyToolkit:
		etkID := extraString(params, "channel_instance_id")
		etkSecret := extraString(params, "channel_instance_secret")
		cli := newRE0Client(re0ClientOptions{
			Mode:        channelEmbyToolkit,
			BaseURL:     effectiveBase,
			SiteBaseURL: siteBase,
			HTTPClient:  httpClient,
			Creds: ChannelCredentials{
				InstanceID:     etkID,
				InstanceSecret: etkSecret,
			},
		})
		defer cli.close()
		if etkID == "" || etkSecret == "" {
			regData, _, rErr := cli.doPhysical(ctx, http.MethodPost, "/api/etk/register", nil, doCallOptions{omitAuthHeader: true, skipGap: true})
			if rErr != nil {
				return nil, rErr
			}
			var regMap map[string]any
			if err := json.Unmarshal(regData, &regMap); err != nil || regMap == nil {
				return nil, fmt.Errorf("EmbyToolkit 实例注册响应格式异常")
			}
			etkID = firstNonEmptyString(toStr(regMap["instance_id"]), toStr(regMap["id"]))
			etkSecret = firstNonEmptyString(toStr(regMap["instance_secret"]), toStr(regMap["secret"]))
			if etkID == "" || etkSecret == "" {
				return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "EmbyToolkit 实例注册响应缺少 instance_id 或 instance_secret")
			}
			cli.setCreds(ChannelCredentials{
				Channel:        string(channelEmbyToolkit),
				InstanceID:     etkID,
				InstanceSecret: etkSecret,
			}, false)
		}
		authData, _, aErr := cli.doPhysical(ctx, http.MethodPost, "/api/etk/authorize-url", map[string]any{}, doCallOptions{skipGap: true})
		if aErr != nil {
			return nil, aErr
		}
		var authMap map[string]any
		if err := json.Unmarshal(authData, &authMap); err != nil || authMap == nil {
			return nil, fmt.Errorf("EmbyToolkit 获取授权地址响应格式异常")
		}
		authorizeURL = firstNonEmptyString(toStr(authMap["authorize_url"]), toStr(authMap["authorization_url"]), toStr(authMap["url"]))
		if authorizeURL == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "EmbyToolkit 授权响应缺少 authorize_url")
		}
		sess.etkInstanceID = etkID
		sess.etkInstanceSecret = etkSecret
		sess.message = "点击「前往影巢授权」完成登录（EmbyToolkit 免回调渠道），本窗口会自动轮询授权结果"

	case channelTGTO123:
		existingInstallID := extraString(params, "channel_tgto123_install_id")
		installID, openURL, tErr := tgto123StartOAuthURL(existingInstallID, effectiveBase, 0, "")
		if tErr != nil {
			return nil, tErr
		}
		authorizeURL = openURL
		sess.tgto123InstallID = installID
		sess.message = "点击「前往影巢授权」完成登录（TGTO123 免回调渠道），本窗口会自动轮询授权结果"

	case channelOneStrm:
		sdkAccountID := firstNonEmptyString(
			extraString(params, "channel_onestrm_sdk_account_id"),
			"hexgate-"+sessionID[:16],
		)
		returnURL := appendQueryParam(appendQueryParam(callbackURL, "relay", "1"), "pid", sessionID)
		cli := newRE0Client(re0ClientOptions{
			Mode:        channelOneStrm,
			BaseURL:     effectiveBase,
			SiteBaseURL: siteBase,
			HTTPClient:  httpClient,
			Creds: ChannelCredentials{
				OneStrmSDKAccount: sdkAccountID,
			},
		})
		defer cli.close()
		startData, _, sErr := cli.doPhysical(ctx, http.MethodPost, "/api/onestrm/oauth/start", map[string]any{
			"scope":          oneStrmOAuthScope,
			"name":           "Hexgate",
			"return_url":     returnURL,
			"sdk_account_id": sdkAccountID,
		}, doCallOptions{skipGap: true})
		if sErr != nil {
			return nil, sErr
		}
		var m map[string]any
		if err := json.Unmarshal(startData, &m); err != nil || m == nil {
			return nil, fmt.Errorf("OneStrm OAuth start 响应格式异常")
		}
		authorizeURL = firstNonEmptyString(toStr(m["authorize_url"]), toStr(m["authorization_url"]), toStr(m["url"]))
		if authorizeURL == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "OneStrm OAuth start 响应缺少 authorize_url")
		}
		synced := cli.getCreds()
		sess.onestrmSDKAccount = firstNonEmptyString(synced.OneStrmSDKAccount, toStr(m["sdk_account_id"]), sdkAccountID)
		sess.onestrmOAuthState = firstNonEmptyString(synced.OneStrmOAuthState, toStr(m["oauth_state"]))
		sess.onestrmAccessToken = firstNonEmptyString(synced.AccessToken, toStr(m["access_token"]))
		sess.onestrmRefreshTok = firstNonEmptyString(synced.RefreshToken, toStr(m["refresh_token"]))
		sess.message = "点击「前往影巢授权」完成登录（OneStrm 渠道），授权后会自动回传并同步状态"
	}

	p.oauthMu.Lock()
	if p.oauthSessions == nil {
		p.oauthSessions = make(map[string]*hdhiveOAuthSession)
	}
	p.cleanupOAuthSessionsLocked(now)
	p.oauthSessions[sessionID] = sess
	p.oauthMu.Unlock()

	res := map[string]any{
		"channel":              string(mode),
		"channel_label":        mode.displayName(),
		"external_relay_oauth": mode.isExternalRelayOAuth(),
	}
	if callbackURL != "" {
		res["callback_url"] = callbackURL
	}
	if sess.state != "" {
		res["state"] = sess.state
	}

	return &vfsplugin.AuthStartResponse{
		SessionID: sessionID,
		Status:    "pending",
		AuthURL:   authorizeURL,
		Message:   sess.message,
		Result:    res,
	}, nil
}

func (p *HdhivePlugin) PollAuthFlow(ctx context.Context, flowID, sessionID string) (*vfsplugin.AuthStatusResponse, error) {
	if strings.TrimSpace(flowID) != hdhiveOAuthFlowID {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的认证流程: %s", flowID)
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "缺少 session_id")
	}

	now := time.Now()
	p.oauthMu.Lock()
	sess, ok := p.oauthSessions[sessionID]
	if !ok || sess == nil {
		p.oauthMu.Unlock()
		return &vfsplugin.AuthStatusResponse{
			SessionID: sessionID,
			Status:    "expired",
			Message:   "授权会话不存在或已过期，请点击重试",
		}, nil
	}
	if sess.status == "pending" && now.After(sess.expiresAt) {
		sess.status = "expired"
		sess.message = "授权会话已超时，请点击重试"
	}

	shouldPollExternal := sess.status == "pending" &&
		(sess.channel == channelEmbyToolkit || sess.channel == channelTGTO123 || sess.channel == channelOneStrm) &&
		(sess.lastPollAt.IsZero() || now.Sub(sess.lastPollAt) >= 1200*time.Millisecond)
	var sessionCopy hdhiveOAuthSession
	if shouldPollExternal {
		sess.lastPollAt = now
		sessionCopy = *sess
	} else {
		var resCopy map[string]any
		if len(sess.result) > 0 {
			resCopy = make(map[string]any, len(sess.result))
			maps.Copy(resCopy, sess.result)
		}
		resp := &vfsplugin.AuthStatusResponse{
			SessionID: sessionID,
			Status:    sess.status,
			Message:   sess.message,
			Result:    resCopy,
		}
		p.oauthMu.Unlock()
		return resp, nil
	}
	p.oauthMu.Unlock()

	if resData, msg, authorized, _ := p.pollExternalAuthChannel(ctx, sessionCopy); authorized {
		p.oauthMu.Lock()
		if cur, exists := p.oauthSessions[sessionID]; exists && cur != nil {
			cur.status = "completed"
			cur.message = msg
			cur.result = make(map[string]any, len(resData))
			maps.Copy(cur.result, resData)
			cur.doneAt = time.Now()
		}
		p.oauthMu.Unlock()
		return &vfsplugin.AuthStatusResponse{
			SessionID: sessionID,
			Status:    "completed",
			Message:   msg,
			Result:    resData,
		}, nil
	}

	p.oauthMu.Lock()
	defer p.oauthMu.Unlock()
	cur := p.oauthSessions[sessionID]
	if cur == nil {
		return &vfsplugin.AuthStatusResponse{SessionID: sessionID, Status: "expired", Message: "授权会话已过期"}, nil
	}
	var resCopy map[string]any
	if len(cur.result) > 0 {
		resCopy = make(map[string]any, len(cur.result))
		maps.Copy(resCopy, cur.result)
	}
	return &vfsplugin.AuthStatusResponse{
		SessionID: sessionID,
		Status:    cur.status,
		Message:   cur.message,
		Result:    resCopy,
	}, nil
}

func (p *HdhivePlugin) pollExternalAuthChannel(ctx context.Context, sess hdhiveOAuthSession) (map[string]any, string, bool, error) {
	httpClient, err := newHdhiveHTTPClient(sess.proxyURL, sess.insecureTLS, 15*time.Second)
	if err != nil {
		return nil, "", false, err
	}
	creds := ChannelCredentials{
		Channel:           string(sess.channel),
		InstanceID:        sess.etkInstanceID,
		InstanceSecret:    sess.etkInstanceSecret,
		TGTO123InstallID:  sess.tgto123InstallID,
		OneStrmSDKAccount: sess.onestrmSDKAccount,
		OneStrmOAuthState: sess.onestrmOAuthState,
		AccessToken:       sess.onestrmAccessToken,
		RefreshToken:      sess.onestrmRefreshTok,
	}
	cli := newRE0Client(re0ClientOptions{
		Mode:        sess.channel,
		BaseURL:     sess.channelBaseURL,
		SiteBaseURL: sess.siteBaseURL,
		HTTPClient:  httpClient,
		Creds:       creds,
	})
	defer cli.close()

	statusMap, err := cli.ProxyStatus(ctx)
	if err != nil {
		return nil, "", false, err
	}

	switch sess.channel {
	case channelEmbyToolkit:
		hasTok, _ := asOptBool(statusMap["has_access_token"])
		authFlag, _ := asOptBool(statusMap["authorized"])
		if !hasTok && !authFlag {
			return nil, "", false, nil
		}
		resData, msg := finalizeOAuthAccountResult(ctx, sess, cli, cli.getCreds(), "", "")
		return resData, msg, true, nil

	case channelTGTO123:
		authReq, hasAuthReq := asOptBool(statusMap["auth_required"])
		if hasAuthReq && authReq {
			return nil, "", false, nil
		}
		hasTok, hasTokPresent := asOptBool(statusMap["has_access_token"])
		authFlag, authFlagPresent := asOptBool(statusMap["authorized"])
		if hasTokPresent && !hasTok {
			return nil, "", false, nil
		}
		if authFlagPresent && !authFlag {
			return nil, "", false, nil
		}
		// 按官方规范：TGTO123 若 /me 返回 404 视为尚未授权（避免假绿）
		me, mErr := cli.GetMe(ctx)
		if mErr != nil {
			var oErr *openAPIError
			if errors.As(mErr, &oErr) && (oErr.Status == http.StatusNotFound || oErr.ErrorClass == "reauth_required") {
				return nil, "", false, nil
			}
			// 仅当 status 明确给出已授权标志时容忍 /me 临时异常
			if !hasTok && !authFlag {
				return nil, "", false, mErr
			}
		}
		resData, msg := finalizeOAuthAccountResultWithMe(sess, cli.getCreds(), me, mErr, "", "")
		return resData, msg, true, nil

	case channelOneStrm:
		if !onestrmIsAuthorized(statusMap) {
			return nil, "", false, nil
		}
		synced := cli.getCreds()
		if synced.OneStrmSDKAccount == "" {
			synced.OneStrmSDKAccount = sess.onestrmSDKAccount
		}
		if st := toStr(statusMap["oauth_state"]); st != "" {
			synced.OneStrmOAuthState = st
		}
		if tok := toStr(statusMap["access_token"]); tok != "" {
			synced.AccessToken = tok
		}
		if ref := toStr(statusMap["refresh_token"]); ref != "" {
			synced.RefreshToken = ref
		}
		cli.setCreds(synced, false)
		resData, msg := finalizeOAuthAccountResult(ctx, sess, cli, synced, "", "")
		return resData, msg, true, nil

	default:
		return nil, "", false, nil
	}
}

func (p *HdhivePlugin) ExecutePluginAction(ctx context.Context, actionID string, params map[string]any) (*vfsplugin.ActionResponse, error) {
	switch strings.ToLower(strings.TrimSpace(actionID)) {
	case "complete_oauth_callback", "symedia_oauth_callback":
		return p.completeOAuthCallback(ctx, params)
	default:
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeUnsupported, "不支持的插件级动作: %s", actionID)
	}
}

func parseOAuthCallbackError(params map[string]any) string {
	errCode := firstNonEmptyString(extraString(params, "error"), extraString(params, "err"))
	errDesc := firstNonEmptyString(extraString(params, "error_description"), extraString(params, "details"), extraString(params, "message"))
	if rawURL := firstNonEmptyString(extraString(params, "callback_url"), extraString(params, "url")); rawURL != "" {
		if u, err := neturl.Parse(rawURL); err == nil {
			q := u.Query()
			if errCode == "" {
				errCode = firstNonEmptyString(q.Get("error"), q.Get("err"))
			}
			if errDesc == "" {
				errDesc = firstNonEmptyString(q.Get("error_description"), q.Get("details"), q.Get("message"))
			}
		}
	}
	if errCode == "" {
		return ""
	}
	if errDesc != "" {
		return fmt.Sprintf("%s: %s", errCode, errDesc)
	}
	return errCode
}

func extractCallbackQueryParam(params map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(extraString(params, k)); v != "" {
			return v
		}
	}
	if rawURL := firstNonEmptyString(extraString(params, "callback_url"), extraString(params, "url")); rawURL != "" {
		if u, err := neturl.Parse(rawURL); err == nil {
			q := u.Query()
			for _, k := range keys {
				if v := strings.TrimSpace(q.Get(k)); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func extractSessionIDFromCallbackURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return ""
	}
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return ""
	}
	const marker = "/api/plugins/hdhive/oauth/callback/"
	if idx := strings.Index(u.Path, marker); idx >= 0 {
		tail := strings.Trim(u.Path[idx+len(marker):], "/")
		if tail != "" && !strings.Contains(tail, "/") {
			return tail
		}
	}
	return firstNonEmptyString(u.Query().Get("pid"), u.Query().Get("session_id"))
}

func (p *HdhivePlugin) lookupOAuthSessionLocked(params map[string]any) (string, *hdhiveOAuthSession) {
	if sid := strings.TrimSpace(extraString(params, "session_id")); sid != "" {
		if sess, ok := p.oauthSessions[sid]; ok && sess != nil {
			return sid, sess
		}
	}
	if pid := extractCallbackQueryParam(params, "pid"); pid != "" {
		if sess, ok := p.oauthSessions[pid]; ok && sess != nil {
			return pid, sess
		}
	}
	if rawURL := firstNonEmptyString(extraString(params, "callback_url"), extraString(params, "url")); rawURL != "" {
		if sid := extractSessionIDFromCallbackURL(rawURL); sid != "" {
			if sess, ok := p.oauthSessions[sid]; ok && sess != nil {
				return sid, sess
			}
		}
	}
	if state := extractCallbackQueryParam(params, "state"); state != "" {
		for id, sess := range p.oauthSessions {
			if sess != nil && sess.state != "" && sess.state == state {
				return id, sess
			}
		}
	}
	return "", nil
}

func buildPersistExtraForChannel(mode channelMode, creds ChannelCredentials, accountLabel string) map[string]any {
	out := map[string]any{
		"channel":                    string(mode),
		"channel_authorized_channel": string(mode),
	}
	if strings.TrimSpace(accountLabel) != "" {
		out["channel_account_label"] = strings.TrimSpace(accountLabel)
	}
	switch mode {
	case channelSymedia:
		out["symedia_proxy_userid"] = creds.SymediaUserID
		out["symedia_proxy_user_key"] = creds.ProxyUserKey
	case channelNextEmby, channelCMS, channelEmbyPulse:
		out["channel_access_token"] = creds.AccessToken
		if creds.RefreshToken != "" {
			out["channel_refresh_token"] = creds.RefreshToken
		}
		if mode == channelNextEmby && creds.APIKey != "" && creds.APIKey != defaultNextEmbyAPIKey {
			out["channel_api_key"] = creds.APIKey
		}
	case channelEmbyToolkit:
		out["channel_instance_id"] = creds.InstanceID
		out["channel_instance_secret"] = creds.InstanceSecret
	case channelTGTO123:
		out["channel_tgto123_install_id"] = creds.TGTO123InstallID
	case channelOneStrm:
		out["channel_onestrm_sdk_account_id"] = creds.OneStrmSDKAccount
		if creds.OneStrmOAuthState != "" {
			out["channel_onestrm_oauth_state"] = creds.OneStrmOAuthState
		}
		if creds.AccessToken != "" {
			out["channel_access_token"] = creds.AccessToken
		}
		if creds.RefreshToken != "" {
			out["channel_refresh_token"] = creds.RefreshToken
		}
	}
	return out
}

func finalizeOAuthAccountResult(ctx context.Context, sess hdhiveOAuthSession, cli *re0Client, creds ChannelCredentials, usernameHint, refreshExpiresHint string) (map[string]any, string) {
	me, mErr := cli.GetMe(ctx)
	return finalizeOAuthAccountResultWithMe(sess, creds, me, mErr, usernameHint, refreshExpiresHint)
}

func finalizeOAuthAccountResultWithMe(sess hdhiveOAuthSession, creds ChannelCredentials, me *meResult, mErr error, usernameHint, refreshExpiresHint string) (map[string]any, string) {
	resData := map[string]any{
		"channel":       string(sess.channel),
		"channel_label": sess.channel.displayName(),
		"instance_id":   sess.instanceID,
		"verified":      false,
	}
	if sess.channel == channelSymedia {
		resData["symedia_proxy_userid"] = creds.SymediaUserID
		resData["symedia_proxy_user_key"] = creds.ProxyUserKey
		resData["userid"] = creds.SymediaUserID
		resData["proxy_user_key"] = creds.ProxyUserKey
		resData["refresh_expires_at"] = refreshExpiresHint
		resData["username"] = usernameHint
	}

	fallbackIdentity := firstNonEmptyString(usernameHint, sess.channel.displayName())
	if sess.channel == channelSymedia && creds.SymediaUserID != "" {
		fallbackIdentity = firstNonEmptyString(usernameHint, "UID "+creds.SymediaUserID)
	}
	accountLabel := fallbackIdentity
	msg := fmt.Sprintf("影巢授权成功（%s）", fallbackIdentity)

	if mErr == nil && me != nil {
		label := firstNonEmptyString(me.User.Nickname, me.User.Username, usernameHint, fmt.Sprintf("UID %d", me.User.ID))
		accountLabel = fmt.Sprintf("%s（%d 积分）", label, me.User.Points)
		resData["verified"] = true
		resData["user_id"] = me.User.ID
		resData["username"] = firstNonEmptyString(me.User.Username, usernameHint)
		resData["nickname"] = firstNonEmptyString(me.User.Nickname, label)
		resData["points"] = me.User.Points
		resData["vip"] = me.User.VIP
		msg = fmt.Sprintf("影巢授权成功（%s）：%s（当前积分 %d）", sess.channel.displayName(), label, me.User.Points)
	} else if mErr != nil {
		resData["verify_error"] = mErr.Error()
		msg = fmt.Sprintf("影巢授权参数已接收（%s），但校验账号时暂遇异常：%v", fallbackIdentity, mErr)
	}

	resData["account"] = accountLabel
	resData["persist_extra"] = buildPersistExtraForChannel(sess.channel, creds, accountLabel)
	return resData, msg
}

func (p *HdhivePlugin) completeOAuthCallback(ctx context.Context, params map[string]any) (*vfsplugin.ActionResponse, error) {
	now := time.Now()
	p.oauthMu.Lock()
	sessionID, sess := p.lookupOAuthSessionLocked(params)
	if sess == nil {
		p.oauthMu.Unlock()
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "授权会话不存在或已过期，请返回 Hexgate 重新发起登录")
	}
	if sess.status == "completed" && len(sess.result) > 0 {
		resCopy := make(map[string]any, len(sess.result))
		maps.Copy(resCopy, sess.result)
		msg := sess.message
		p.oauthMu.Unlock()
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: msg,
			Data:    resCopy,
		}, nil
	}
	if now.After(sess.expiresAt) {
		sess.status = "expired"
		sess.message = "授权会话已超时，请重新点击登录"
		p.oauthMu.Unlock()
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "授权会话已超时，请返回 Hexgate 重新发起登录")
	}
	sessionCopy := *sess
	p.oauthMu.Unlock()

	if cbErr := parseOAuthCallbackError(params); cbErr != "" {
		p.oauthMu.Lock()
		if cur, exists := p.oauthSessions[sessionID]; exists && cur != nil {
			cur.status = "failed"
			cur.message = "影巢授权未完成: " + cbErr
		}
		p.oauthMu.Unlock()
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeAuth, "影巢授权未完成: %s", cbErr)
	}

	proxyURL := firstNonEmptyString(sessionCopy.proxyURL, extraString(params, "proxy_url"))
	httpClient, err := newHdhiveHTTPClient(proxyURL, sessionCopy.insecureTLS, 20*time.Second)
	if err != nil {
		return nil, err
	}

	var (
		resData map[string]any
		msg     string
	)

	switch sessionCopy.channel {
	case channelSymedia:
		userID, userKey, refreshExpiresAt, username := parseSymediaProxyCallbackParams(params)
		if userID == "" || userKey == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "回调参数缺少 userid 或 proxy_user_key，请确认授权完成后粘贴完整跳转链接")
		}
		cli := newSymediaProxyClient(
			sessionCopy.proxyBaseURL,
			sessionCopy.proxySecret,
			userID,
			userKey,
			defaultUserAgent,
			httpClient,
			nil,
			0,
		)
		cli.siteBaseURL = sessionCopy.siteBaseURL
		defer cli.close()
		creds := cli.getCreds()
		creds.SymediaRefreshText = refreshExpiresAt
		creds.Username = username
		resData, msg = finalizeOAuthAccountResult(ctx, sessionCopy, cli, creds, username, refreshExpiresAt)

	case channelNextEmby:
		accessToken := extractCallbackQueryParam(params, "access_token", "token")
		refreshToken := extractCallbackQueryParam(params, "refresh_token")
		if accessToken == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "NextEmby 回调缺少 access_token，请确认已完成登录授权")
		}
		nowUnix := time.Now().Unix()
		creds := ChannelCredentials{
			Channel:      string(channelNextEmby),
			APIKey:       firstNonEmptyString(sessionCopy.apiKey, defaultNextEmbyAPIKey),
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
		}
		if v, err := strconv.ParseInt(extractCallbackQueryParam(params, "expires_in"), 10, 64); err == nil && v > 0 {
			creds.AccessExpiresAt = nowUnix + v
		}
		if v, err := strconv.ParseInt(extractCallbackQueryParam(params, "refresh_expires_in"), 10, 64); err == nil && v > 0 {
			creds.RefreshExpiresAt = nowUnix + v
		}
		cli := newRE0Client(re0ClientOptions{
			Mode:        channelNextEmby,
			BaseURL:     sessionCopy.channelBaseURL,
			SiteBaseURL: sessionCopy.siteBaseURL,
			HTTPClient:  httpClient,
			Creds:       creds,
		})
		defer cli.close()
		resData, msg = finalizeOAuthAccountResult(ctx, sessionCopy, cli, creds, "", "")

	case channelCMS, channelEmbyPulse:
		code := extractCallbackQueryParam(params, "code")
		state := extractCallbackQueryParam(params, "state")
		if code == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "回调参数缺少授权码 code，请重新发起授权")
		}
		if sessionCopy.state != "" && state != "" && state != sessionCopy.state {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeAuth, "OAuth state 校验不匹配，请重新发起授权")
		}
		cli := newRE0Client(re0ClientOptions{
			Mode:        sessionCopy.channel,
			BaseURL:     sessionCopy.channelBaseURL,
			SiteBaseURL: sessionCopy.siteBaseURL,
			HTTPClient:  httpClient,
		})
		defer cli.close()

		var tokenPath string
		var tokenBody map[string]any
		if sessionCopy.channel == channelCMS {
			tokenPath = cmsAPIPathPrefix + "/oauth/token"
			tokenBody = map[string]any{
				"code":         code,
				"redirect_uri": sessionCopy.callbackURL,
			}
		} else {
			// EmbyPulse 换票必须传中转站的 relay redirect_uri（而不是本地 Hexgate 回调地址）
			relayRedir := firstNonEmptyString(
				sessionCopy.relayRedirectURI,
				strings.TrimRight(sessionCopy.channelBaseURL, "/")+embyPulseRelayCallbackPath,
			)
			tokenPath = "/hdhive/oauth/token"
			tokenBody = map[string]any{
				"grant_type":   "authorization_code",
				"code":         code,
				"redirect_uri": relayRedir,
			}
		}
		tokenData, _, tErr := cli.doPhysical(ctx, http.MethodPost, tokenPath, tokenBody, doCallOptions{
			omitAuthHeader:  true,
			noRefreshReplay: true,
			skipGap:         true,
		})
		if tErr != nil {
			return nil, tErr
		}
		var tm map[string]any
		if uErr := json.Unmarshal(tokenData, &tm); uErr != nil || tm == nil {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeInternal, "OAuth 换票响应格式异常")
		}
		accessToken := strings.TrimSpace(toStr(firstOf(tm, "access_token", "token")))
		if accessToken == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeAuth, "OAuth 换票响应缺少 access_token")
		}
		refreshToken := strings.TrimSpace(toStr(firstOf(tm, "refresh_token")))
		nowUnix := time.Now().Unix()
		creds := ChannelCredentials{
			Channel:      string(sessionCopy.channel),
			AccessToken:  accessToken,
			RefreshToken: refreshToken,
		}
		if v := toInt64(firstOf(tm, "expires_in")); v > 0 {
			creds.AccessExpiresAt = nowUnix + v
		}
		if v := toInt64(firstOf(tm, "refresh_expires_in")); v > 0 {
			creds.RefreshExpiresAt = nowUnix + v
		}
		cli.setCreds(creds, false)
		resData, msg = finalizeOAuthAccountResult(ctx, sessionCopy, cli, creds, "", "")

	case channelOneStrm, channelEmbyToolkit, channelTGTO123:
		rData, rMsg, authorized, pErr := p.pollExternalAuthChannel(ctx, sessionCopy)
		if pErr != nil {
			return nil, pErr
		}
		if !authorized {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeAuth, "%s 尚未检测到已授权状态，请稍候或在授权弹窗等待自动同步", sessionCopy.channel.displayName())
		}
		resData, msg = rData, rMsg

	default:
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的渠道: %s", sessionCopy.channel)
	}

	p.oauthMu.Lock()
	if cur, exists := p.oauthSessions[sessionID]; exists && cur != nil {
		cur.status = "completed"
		cur.message = msg
		cur.result = make(map[string]any, len(resData))
		maps.Copy(cur.result, resData)
		cur.doneAt = time.Now()
	}
	p.oauthMu.Unlock()

	return &vfsplugin.ActionResponse{
		OK:      true,
		Message: msg,
		Data:    resData,
	}, nil
}
