package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

const (
	pluginID      = "hdhive"
	pluginVersion = "0.4.3"
)

type HdhivePlugin struct {
	mu       sync.RWMutex
	stateDir string

	oauthMu       sync.Mutex
	oauthSessions map[string]*hdhiveOAuthSession
}

func (p *HdhivePlugin) SetStateDir(dir string) {
	p.mu.Lock()
	p.stateDir = strings.TrimSpace(dir)
	p.mu.Unlock()
}

func (p *HdhivePlugin) getStateDir() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.stateDir
}

func (p *HdhivePlugin) Manifest() vfsplugin.Manifest {
	minInterval := 1.0
	maxInterval := 30.0
	stepHalf := 0.5
	minZero := 0.0
	minOne := 1.0
	maxUnlockMin := 10.0
	hour8 := 8
	return vfsplugin.Manifest{
		ID:          pluginID,
		Category:    vfsplugin.CategorySource,
		DisplayName: "影巢（RE0 / HDHive）影视库",
		Version:     pluginVersion,
		APIVersion:  vfsplugin.APIVersion,
		Capabilities: []vfsplugin.Capability{
			vfsplugin.CapSourceSearch,
			vfsplugin.CapSourceDetail,
			vfsplugin.CapSourcePayload,
			vfsplugin.CapSourceDiagnose,
			vfsplugin.CapSourceCloudShare,
			vfsplugin.CapSourceTMDBIndexed,
		},
		DefaultPolicy: &vfsplugin.HostPolicyDefaults{
			APIQPS:         0.8,
			MinIntervalSec: 1.0,
			JitterRatio:    0.2,
			MaxConcurrent:  2,
		},
		ScheduledActions: []vfsplugin.ScheduledActionSpec{
			{
				ID:               "auto_signin",
				ActionID:         "checkin",
				Title:            "自动签到",
				DefaultCron:      "0 5 8 * * *",
				EnableExtraKey:   "auto_signin",
				ModeExtraKey:     "signin_mode",
				CatchupAfterHour: &hour8,
			},
		},
		AuthFlows: []vfsplugin.AuthFlowSpec{
			{
				ID:                hdhiveOAuthFlowID,
				Title:             "一键登录影巢账号",
				Description:       "支持多条官方/社区中转渠道，免回调渠道支持浏览器授权后自动轮询同步。",
				Kind:              "oauth",
				CallbackAction:    "complete_oauth_callback",
				ChannelField:      "channel",
				AccountLabelField: "channel_account_label",
				AuthCheckFields: []string{
					"symedia_proxy_userid",
					"channel_access_token",
					"channel_refresh_token",
					"channel_instance_id",
					"channel_tgto123_install_id",
					"channel_onestrm_sdk_account_id",
				},
			},
		},
		UIEntry: &vfsplugin.PluginUIEntry{
			Enabled:     true,
			Title:       "影巢榜单与权益",
			Description: "账号积分与周免额度看板、官方 RSS 站内最多解锁/最近更新榜、点选实时询价与一键解锁转存 115",
			EntryPath:   "index.html",
			Width:       "1060px",
			Height:      720,
			Permissions: []string{"action", "dispatch_source", "read_search_meta"},
		},
		ConfigSchema: vfsplugin.SchemaForm{
			Fields: []vfsplugin.SchemaField{
				{
					Key:     "channel",
					Label:   "影巢接入渠道",
					Type:    "select",
					Default: string(channelSymedia),
					Options: []string{
						string(channelSymedia),
						string(channelNextEmby),
						string(channelEmbyPulse),
						string(channelTGTO123),
						string(channelEmbyToolkit),
						string(channelOneStrm),
						string(channelCMS),
					},
					OptionItems: []vfsplugin.SchemaOption{
						{
							Value:       string(channelSymedia),
							Label:       "Symedia 代理 (s) · 默认 · 支持实时询价",
							Description: "HKDF+HMAC 会话签名代理，支持分享实时询价与周免额度查询，需浏览器回调",
						},
						{
							Value:       string(channelNextEmby),
							Label:       "NextEmby 中转 (n) · 支持实时询价",
							Description: "开放中转渠道，直返 Token 授权，支持分享实时询价与周免额度查询",
						},
						{
							Value:       string(channelEmbyPulse),
							Label:       "EmbyPulse 中转 (p) · 支持实时询价",
							Description: "支持分享实时询价、周免额度与 401 自动静默续期，要求回调路径固定",
						},
						{
							Value:       string(channelTGTO123),
							Label:       "TGTO123 中转 (t) · 免回调 · 支持实时询价",
							Description: "无需本地公网回调，浏览器授权后自动轮询同步，支持分享实时询价",
						},
						{
							Value:       string(channelEmbyToolkit),
							Label:       "EmbyToolkit 中转 (e) · 免回调",
							Description: "无需本地公网回调，自动注册实例并轮询授权状态，支持 VIP 权益与撤销",
						},
						{
							Value:       string(channelOneStrm),
							Label:       "OneStrm 中转 (o) · 回调/轮询同步",
							Description: "HMAC 签名中转，支持回跳自动同步与轮询兜底，支持 VIP 权益与撤销",
						},
						{
							Value:       string(channelCMS),
							Label:       "CMS 中转 (c) · OAuth 换票",
							Description: "全 POST 协议与 OAuth 授权码换票，覆盖搜源、解锁与每日签到",
						},
					},
					Help: "支持 7 条 RE0 官方/社区中转渠道：symedia(s) / nextemby(n) / embypulse(p) / tgto123(t·免回调) / embytoolkit(e·免回调) / onestrm(o) / cms(c)；切换渠道后需重新一键授权",
				},
				{
					Key:         "base_url",
					Label:       "站点地址",
					Type:        "url",
					Default:     defaultBaseURL,
					Placeholder: defaultBaseURL,
					Advanced:    true,
					Help:        "默认 https://re0.me；用于拼装详情链接，需海外节点或通过代理访问",
				},
				{
					Key:         "channel_base_url",
					Label:       "渠道中转地址（可选，留空用所选渠道默认）",
					Type:        "url",
					Placeholder: "留空自动按所选渠道使用默认中转地址",
					Advanced:    true,
					Help:        "仅在自建中转或需要覆盖默认域名时填写；Symedia 渠道若此项留空会回退读取下方 Symedia 代理地址",
				},
				{
					Key:         "channel_api_key",
					Label:       "渠道 API Key（可选，仅 NextEmby）",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "NextEmby 渠道留空使用内置默认值",
					Help:        "仅 NextEmby (n) 渠道需要 X-API-Key；留空自动使用内置默认 Key",
				},
				{
					Key:         "channel_callback_url",
					Label:       "OAuth 回调地址（可选，留空自动推断）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "http://localhost:2084/api/plugins/hdhive/oauth/callback",
					Help:        "供需要浏览器回调的渠道（s/n/p/c/o）使用；EmbyPulse 要求路径严格为 /api/plugins/hdhive/oauth/callback；免回调渠道（t/e）无需配置",
				},
				{
					Key:         "channel_access_token",
					Label:       "渠道 Access Token（授权自动填充）",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "完成一键授权后自动写入（n / c / p / o）",
				},
				{
					Key:         "channel_refresh_token",
					Label:       "渠道 Refresh Token（授权自动填充）",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "完成一键授权后自动写入，用于后台静默续期",
				},
				{
					Key:         "channel_instance_id",
					Label:       "EmbyToolkit Instance ID（授权自动填充）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "EmbyToolkit (e) 渠道自动注册生成",
				},
				{
					Key:         "channel_instance_secret",
					Label:       "EmbyToolkit Instance Secret（授权自动填充）",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "EmbyToolkit (e) 渠道自动注册生成",
				},
				{
					Key:         "channel_tgto123_install_id",
					Label:       "TGTO123 Install ID（授权自动填充）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "TGTO123 (t) 渠道自动生成 inst_...",
				},
				{
					Key:         "channel_onestrm_sdk_account_id",
					Label:       "OneStrm SDK Account ID（授权自动填充）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "OneStrm (o) 渠道自动生成",
				},
				{
					Key:         "channel_onestrm_oauth_state",
					Label:       "OneStrm OAuth State（授权自动填充）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "OneStrm (o) 渠道自动保存",
				},
				{
					Key:         "channel_authorized_channel",
					Label:       "已授权渠道标记",
					Type:        "text",
					Advanced:    true,
					Placeholder: "授权完成后自动记录",
				},
				{
					Key:         "channel_account_label",
					Label:       "已授权账号摘要",
					Type:        "text",
					Advanced:    true,
					Placeholder: "授权完成后自动记录",
				},
				{
					Key:         "symedia_proxy_base_url",
					Label:       "Symedia 代理地址",
					Type:        "url",
					Default:     defaultSymediaProxyBaseURL,
					Placeholder: defaultSymediaProxyBaseURL,
					Advanced:    true,
					Help:        "Symedia (s) 渠道专用地址；默认 https://hdhive.symedia.top",
				},
				{
					Key:         "symedia_proxy_secret",
					Label:       "Symedia 代理共享密钥",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "留空使用 Symedia 客户端内置密钥",
					Help:        "Symedia (s) 渠道的会话/请求签名共享密钥；留空使用内置默认密钥",
				},
				{
					Key:         "symedia_proxy_userid",
					Label:       "Symedia 代理 userid",
					Type:        "text",
					Advanced:    true,
					Placeholder: "OAuth 回调返回的 userid",
					Help:        "经 Symedia 代理完成 OAuth 授权后自动写入",
				},
				{
					Key:         "symedia_proxy_user_key",
					Label:       "Symedia 代理 proxy_user_key",
					Type:        "password",
					Secret:      true,
					Advanced:    true,
					Placeholder: "OAuth 回调返回的 proxy_user_key",
					Help:        "Symedia 代理访问用的不可枚举用户标识，随 X-Proxy-User-Key 头发送",
				},
				{
					Key:         "symedia_proxy_callback_url",
					Label:       "Symedia 代理 OAuth 回调地址",
					Type:        "text",
					Advanced:    true,
					Placeholder: "http://localhost:2084/api/plugins/hdhive/oauth/callback",
					Help:        "Symedia (s) 渠道历史回调配置项（若上方「OAuth 回调地址」已填写则优先使用上方项）",
				},
				{
					Key:         "proxy_url",
					Label:       "独立代理地址（可选，留空跟随系统代理）",
					Type:        "text",
					Advanced:    true,
					Placeholder: "如 http://127.0.0.1:7890；填 direct 强制直连",
					Help:        "留空自动继承系统代理，确保走海外节点以通过 Cloudflare",
				},
				{
					Key:     "auto_unlock_paid",
					Label:   "订阅自动消耗积分解锁",
					Type:    "boolean",
					Default: false,
					Help:    "默认关闭以保护积分：关闭时订阅仅自动使用免费/已解锁资源；手动搜源仍可按需点击解锁",
				},
				{
					Key:      "max_unlock_cost_per_item",
					Label:    "单资源自动解锁积分上限",
					Type:     "number",
					Default:  10,
					Min:      &minZero,
					Advanced: true,
					Help:     "超过该积分的资源不会由自动订阅解锁（0 表示不限）",
				},
				{
					Key:     "daily_point_budget",
					Label:   "每日自动解锁积分预算",
					Type:    "number",
					Default: 30,
					Min:     &minZero,
					Help:    "当日累计自动消耗达到上限后停止付费解锁（0 表示不限）",
				},
				{
					Key:      "min_points_reserve",
					Label:    "保底保留积分",
					Type:     "number",
					Default:  50,
					Min:      &minZero,
					Advanced: true,
					Help:     "自动解锁后剩余积分低于该阈值时拒绝解锁",
				},
				{
					Key:      "max_unlocks_per_min",
					Label:    "每分钟解锁次数上限",
					Type:     "number",
					Default:  defaultSafeUnlocksPerMin,
					Min:      &minOne,
					Max:      &maxUnlockMin,
					Advanced: true,
					Help:     "默认 3 次/分钟（同时强制两次解锁至少间隔 5 秒），防止触发上游频控冷却",
				},
				{
					Key:      "include_offline",
					Label:    "返回磁力 / ED2K 离线资源",
					Type:     "boolean",
					Default:  true,
					Advanced: true,
					Help:     "开启后同时返回影巢站内的 115 分享与离线（磁力/ED2K）资源",
				},
				{
					Key:     "auto_signin",
					Label:   "每日自动签到",
					Type:    "boolean",
					Default: false,
					Help:    "开启后由 Hexgate 每日 08:05 自动签到（重启漏签时自动补签），并记录系统日志与通知",
				},
				{
					Key:     "signin_mode",
					Label:   "签到模式",
					Type:    "select",
					Default: "normal",
					Options: []string{"normal", "lucky"},
					Help:    "normal 普通签到（稳定 4-10 积分） / lucky 赌狗签到（高波动，可能扣分；NextEmby 渠道固定普通签到）",
				},
				{
					Key:      "min_interval_sec",
					Label:    "最小请求间隔（秒）",
					Type:     "number",
					Default:  defaultMinIntervalSec,
					Min:      &minInterval,
					Max:      &maxInterval,
					Step:     &stepHalf,
					Advanced: true,
					Help:     "单实例两次请求间的最小冷却间隔（建议 >= 2.0 秒以防风控）",
				},
				{
					Key:      "timeout_sec",
					Label:    "请求超时（秒）",
					Type:     "number",
					Default:  20,
					Advanced: true,
				},
			},
		},
		Actions: []vfsplugin.ActionSpec{
			{
				ID:          "checkin",
				Title:       "立即签到",
				Description: "调用当前渠道的影巢每日签到接口获取积分",
			},
			{
				ID:          "account_info",
				Title:       "查询账号与积分",
				Description: "查询当前影巢账号积分、VIP/周免额度、渠道状态与本地解锁缓存统计",
			},
			{
				ID:          "relogin",
				Title:       "刷新账号登录态",
				Description: "重置会话或刷新 OAuth 令牌并重新校验账号状态",
			},
			{
				ID:          "clear_unlock_cache",
				Title:       "清理本地解锁缓存",
				Description: "清空本地已解锁链接缓存与解锁恢复表（已解锁资源再次取链仍为 0 积分）",
			},
			{
				ID:          "security_check",
				Title:       "校验渠道连接与授权",
				Description: "校验当前影巢中转渠道的签名/连通性与账号授权状态",
			},
			{
				ID:          "quote_share",
				Title:       "查询资源实时价格",
				Description: "调用 /shares/{slug} 获取权威价格与周免状态（支持 n/s/t/p 渠道；参数 slug）",
			},
			{
				ID:          "rss_feed",
				Title:       "拉取站内官方 RSS 榜单",
				Description: "拉取影巢官方公开 RSS（site-most-unlocked 最多解锁 / site-recent-updated 最近更新，支持 website 与 media_type 筛选）",
			},
			{
				ID:          "unlock_share",
				Title:       "解锁单条资源分享",
				Description: "按资源 slug 执行带防重放与本地缓存保护的解锁并返回网盘/离线链接（参数 slug，默认手动放行付费解锁）",
			},
			{
				ID:          "revoke_auth",
				Title:       "撤销当前渠道授权",
				Description: "调用上游撤销接口注销当前授权（支持 NextEmby / EmbyToolkit / OneStrm）",
			},
			{
				ID:          "symedia_proxy_authorize_url",
				Title:       "生成 Symedia 代理授权链接",
				Description: "调用 Symedia HDHive OpenProxy /api/v1/oauth/start 生成影巢 OAuth 授权链接（参数可选 callback_url）",
			},
			{
				ID:          "symedia_proxy_complete_auth",
				Title:       "保存 Symedia 代理回调授权",
				Description: "解析授权回调 URL 或参数 userid / proxy_user_key / refresh_expires_at / username 并保存",
			},
		},
	}
}

func configCredentialsHash(mode channelMode, c ChannelCredentials) string {
	raw := strings.Join([]string{
		string(mode),
		c.AccessToken,
		c.RefreshToken,
		c.APIKey,
		c.InstanceID,
		c.InstanceSecret,
		c.SymediaUserID,
		c.ProxyUserKey,
		c.TGTO123InstallID,
		c.OneStrmSDKAccount,
		c.OneStrmOAuthState,
	}, "|")
	return sha256Hex([]byte(raw))
}

func (p *HdhivePlugin) BuildInstance(_ context.Context, cfg vfsplugin.InstanceConfig) (vfsplugin.Instance, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	parsed, err := neturl.Parse(baseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "影巢站点地址无效: %s", baseURL)
	}

	rawChannel := extraString(cfg.Extra, "channel")
	if rawChannel != "" && !isValidChannelMode(rawChannel) {
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "不支持的影巢渠道: %s", rawChannel)
	}
	mode := parseChannelMode(rawChannel)

	timeout := 20 * time.Second
	if rawTimeout := extraInt(cfg.Extra, "timeout_sec"); rawTimeout > 0 {
		timeout = time.Duration(rawTimeout) * time.Second
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.InsecureTLS {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true
	}
	if proxyRaw := extraString(cfg.Extra, "proxy_url"); proxyRaw != "" {
		switch strings.ToLower(proxyRaw) {
		case "direct", "none", "off":
			tr.Proxy = nil
		default:
			pu, pErr := neturl.Parse(proxyRaw)
			if pErr != nil || pu.Scheme == "" || pu.Host == "" {
				return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "代理地址格式无效（%q），请填写完整地址如 http://127.0.0.1:7890 或填 direct 强制直连", proxyRaw)
			}
			tr.Proxy = http.ProxyURL(pu)
		}
	}

	minIntervalSec := extraFloatDefault(cfg.Extra, "min_interval_sec", defaultMinIntervalSec)
	if minIntervalSec < 1.0 {
		minIntervalSec = 1.0
	}
	maxUnlocksPerMin := extraIntDefault(cfg.Extra, "max_unlocks_per_min", defaultSafeUnlocksPerMin)

	instanceID := firstNonEmptyString(cfg.ID, cfg.Name, "default")
	store := newStateStore(p.getStateDir(), instanceID)
	httpClient := &http.Client{Transport: tr, Timeout: timeout}

	channelBase := strings.TrimSpace(extraString(cfg.Extra, "channel_base_url"))
	if channelBase == "" && mode == channelSymedia {
		channelBase = strings.TrimSpace(extraString(cfg.Extra, "symedia_proxy_base_url"))
	}
	if channelBase == "" {
		channelBase = mode.defaultBaseURL()
	}
	if mode == channelSymedia {
		if err := validateSymediaBaseURL(channelBase); err != nil {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "%v", err)
		}
	}

	proxySecret := strings.TrimSpace(extraString(cfg.Extra, "symedia_proxy_secret"))
	if mode == channelSymedia && proxySecret == "" {
		proxySecret = defaultSymediaProxySecret
	}

	// 从配置提取当前渠道凭据，并与本地 stateStore 协调（配置更新时配置优先，未变更时保留自动刷新后的新 token）
	cfgCreds := ChannelCredentials{
		Channel:           string(mode),
		AccessToken:       extraString(cfg.Extra, "channel_access_token"),
		RefreshToken:      extraString(cfg.Extra, "channel_refresh_token"),
		APIKey:            extraString(cfg.Extra, "channel_api_key"),
		InstanceID:        extraString(cfg.Extra, "channel_instance_id"),
		InstanceSecret:    extraString(cfg.Extra, "channel_instance_secret"),
		SymediaUserID:     extraString(cfg.Extra, "symedia_proxy_userid"),
		ProxyUserKey:      extraString(cfg.Extra, "symedia_proxy_user_key"),
		ProxySecret:       proxySecret,
		TGTO123InstallID:  extraString(cfg.Extra, "channel_tgto123_install_id"),
		OneStrmSDKAccount: extraString(cfg.Extra, "channel_onestrm_sdk_account_id"),
		OneStrmOAuthState: extraString(cfg.Extra, "channel_onestrm_oauth_state"),
	}
	effectiveCreds := cfgCreds
	if mode == channelSymedia {
		storedID, storedKey, storedRefresh, storedUser := store.SymediaProxyAccount()
		snapID, snapKey := store.SymediaProxyConfigSnapshot()
		if cfgCreds.SymediaUserID != snapID || cfgCreds.ProxyUserKey != snapKey {
			store.SaveSymediaProxyAccount(cfgCreds.SymediaUserID, cfgCreds.ProxyUserKey, storedRefresh, storedUser)
			store.SaveSymediaProxyConfigSnapshot(cfgCreds.SymediaUserID, cfgCreds.ProxyUserKey)
		} else if storedID != "" || storedKey != "" {
			effectiveCreds.SymediaUserID = storedID
			effectiveCreds.ProxyUserKey = storedKey
			effectiveCreds.SymediaRefreshText = storedRefresh
			effectiveCreds.Username = storedUser
		}
	} else {
		cfgHash := configCredentialsHash(mode, cfgCreds)
		storedHash := store.GetChannelCfgHash(mode)
		storedCreds, hasStored := store.GetChannelCreds(mode)
		if cfgHash != storedHash {
			store.SaveChannelCreds(mode, cfgCreds)
			store.SaveChannelCfgHash(mode, cfgHash)
		} else if hasStored {
			effectiveCreds = storedCreds
			if cfgCreds.APIKey != "" {
				effectiveCreds.APIKey = cfgCreds.APIKey
			}
		}
	}

	cli := newRE0Client(re0ClientOptions{
		Mode:        mode,
		BaseURL:     channelBase,
		SiteBaseURL: baseURL,
		Secret:      proxySecret,
		UserAgent:   defaultUserAgent,
		Creds:       effectiveCreds,
		HTTPClient:  httpClient,
		Store:       store,
		MinGap:      time.Duration(minIntervalSec * float64(time.Second)),
	})

	signinMode := strings.ToLower(strings.TrimSpace(extraString(cfg.Extra, "signin_mode")))
	if signinMode != "lucky" {
		signinMode = "normal"
	}

	callbackURL := firstNonEmptyString(
		extraString(cfg.Extra, "channel_callback_url"),
		extraString(cfg.Extra, "symedia_proxy_callback_url"),
	)

	inst := &hdhiveInstance{
		BaseNonStorageInstance: vfsplugin.BaseNonStorageInstance{
			PluginKind: vfsplugin.Kind(pluginID),
			Name:       strings.TrimSpace(cfg.Name),
		},
		client:                  cli,
		store:                   store,
		autoUnlockPaid:          extraBoolDefault(cfg.Extra, "auto_unlock_paid", false),
		maxUnlockCostPerItem:    extraIntDefault(cfg.Extra, "max_unlock_cost_per_item", 10),
		dailyPointBudget:        extraIntDefault(cfg.Extra, "daily_point_budget", 30),
		minPointsReserve:        extraIntDefault(cfg.Extra, "min_points_reserve", 50),
		includeOffline:          extraBoolDefault(cfg.Extra, "include_offline", true),
		signinMode:              signinMode,
		autoSignin:              extraBoolDefault(cfg.Extra, "auto_signin", false),
		maxUnlocksPerMin:        maxUnlocksPerMin,
		minUnlockGap:            defaultUnlockMinGap,
		symediaProxyCallbackURL: callbackURL,
		knownResources:          make(map[string]hdhResource),
		rssCache:                make(map[string]*rssCacheEntry),
	}
	return inst, nil
}

type hdhiveInstance struct {
	vfsplugin.BaseNonStorageInstance
	client                  *re0Client
	store                   *stateStore
	autoUnlockPaid          bool
	maxUnlockCostPerItem    int
	dailyPointBudget        int
	minPointsReserve        int
	includeOffline          bool
	signinMode              string
	autoSignin              bool
	maxUnlocksPerMin        int
	minUnlockGap            time.Duration
	symediaProxyCallbackURL string

	knownMu        sync.RWMutex
	knownResources map[string]hdhResource

	rssMu    sync.RWMutex
	rssCache map[string]*rssCacheEntry

	slugLockMu sync.Mutex
	slugLocks  map[string]*sync.Mutex
}

func (i *hdhiveInstance) Close() error {
	if i.client != nil {
		i.client.close()
	}
	return nil
}

func (i *hdhiveInstance) LoginCheck(ctx context.Context) error {
	_, err := i.client.GetMe(ctx)
	return err
}

func (i *hdhiveInstance) DiagnoseSource(ctx context.Context) (*vfsplugin.SourceDiagnoseResponse, error) {
	start := time.Now()
	var checks []vfsplugin.DiagnoseCheck

	// 1) 渠道连接与签名校验
	pingCheckName := "channel_ping"
	if i.client.mode == channelSymedia {
		pingCheckName = "symedia_proxy_ping"
	}
	ping, err := i.client.Ping(ctx)
	if err != nil {
		checks = append(checks, vfsplugin.DiagnoseCheck{Name: pingCheckName, OK: false, Message: err.Error()})
		return &vfsplugin.SourceDiagnoseResponse{
			OK:        false,
			LatencyMs: time.Since(start).Milliseconds(),
			Message:   fmt.Sprintf("影巢渠道（%s）连接失败: %v", i.client.mode.displayName(), err),
			Checks:    checks,
		}, nil
	}
	pingMsg := fmt.Sprintf("%s 连接正常（%s）", i.client.mode.displayName(), i.client.baseURL)
	if appName := toStr(firstOf(ping, "name", "app_name")); appName != "" {
		pingMsg = fmt.Sprintf("%s 连接正常（%s）", i.client.mode.displayName(), appName)
	}
	checks = append(checks, vfsplugin.DiagnoseCheck{Name: pingCheckName, OK: true, Message: pingMsg})

	// 2) 账号信息
	me, mErr := i.client.GetMe(ctx)
	latency := time.Since(start).Milliseconds()
	if mErr != nil {
		checks = append(checks, vfsplugin.DiagnoseCheck{Name: "account", OK: false, Message: mErr.Error()})
		return &vfsplugin.SourceDiagnoseResponse{
			OK:        false,
			LatencyMs: latency,
			Message:   fmt.Sprintf("影巢账号验证失败: %v", mErr),
			Checks:    checks,
		}, nil
	}
	userLabel := firstNonEmptyString(me.User.Nickname, me.User.Username, fmt.Sprintf("UID %d", me.User.ID))
	vipLabel := "普通用户"
	if me.User.VIP {
		vipLabel = "VIP"
		if me.User.VIPUntil != "" {
			vipLabel = "VIP（至 " + me.User.VIPUntil + "）"
		}
	}
	weeklyDesc := ""
	wf := me.WeeklyFree
	if wf == nil && (i.client.mode.supportsWeeklyQuota() || i.client.mode.supportsVIPEntitlements()) {
		if qwf, qErr := i.client.GetWeeklyFreeQuota(ctx); qErr == nil && qwf != nil {
			wf = qwf
		}
	}
	if wf != nil && wf.Known {
		if wf.Unlimited {
			weeklyDesc = " · 本周免费额度：不限"
		} else {
			weeklyDesc = fmt.Sprintf(" · 本周免费剩余 %d/%d", wf.Remaining, wf.Limit)
		}
	}
	checks = append(checks, vfsplugin.DiagnoseCheck{
		Name:    "account",
		OK:      true,
		Message: fmt.Sprintf("%s（%s · %s）· 积分 %d · 连续签到 %d 天 · 已解锁 %d 条%s", userLabel, vipLabel, i.client.authModeLabel(), me.User.Points, me.User.ConsecutiveSignin, me.UnlockCount, weeklyDesc),
	})

	// 3) 渠道能力与预算护栏
	quoteCap := "支持解锁前实时询价"
	if !i.client.mode.supportsShareDetail() {
		quoteCap = "不支持 /shares 询价（按搜源标价校验）"
	}
	todaySpent := i.store.TodaySpent(i.client.now())
	autoDesc := "自动积分解锁：关闭"
	if i.autoUnlockPaid {
		autoDesc = fmt.Sprintf("自动积分解锁：开启（单次上限 %d / 每日预算 %d / 保底 %d）", i.maxUnlockCostPerItem, i.dailyPointBudget, i.minPointsReserve)
	}
	checks = append(checks, vfsplugin.DiagnoseCheck{
		Name:    "budget",
		OK:      true,
		Message: fmt.Sprintf("%s · %s · 今日已消耗 %d 积分 · 本地缓存 %d 条", autoDesc, quoteCap, todaySpent, i.store.UnlockedCount()),
	})

	signinModeLabel := "普通"
	if i.signinMode == "lucky" && i.client.mode != channelNextEmby {
		signinModeLabel = "赌狗"
	}
	signinDesc := fmt.Sprintf("每日自动签到：关闭（模式：%s）", signinModeLabel)
	if i.autoSignin {
		signinDesc = fmt.Sprintf("每日自动签到：开启（08:05 · %s模式）", signinModeLabel)
	}
	if lastDate, lastRes := i.store.GetCheckinState(); lastDate != "" {
		signinDesc = fmt.Sprintf("%s · 最近签到 %s（%s）", signinDesc, lastDate, firstNonEmptyString(lastRes, "已签到"))
	}
	checks = append(checks, vfsplugin.DiagnoseCheck{
		Name:    "signin",
		OK:      true,
		Message: signinDesc,
	})

	return &vfsplugin.SourceDiagnoseResponse{
		OK:        true,
		LatencyMs: latency,
		Message:   fmt.Sprintf("影巢（%s）连接正常：%s，当前积分 %d", i.client.mode.displayName(), userLabel, me.User.Points),
		Checks:    checks,
	}, nil
}

func (i *hdhiveInstance) ExecuteAction(ctx context.Context, actionID string, params map[string]any) (*vfsplugin.ActionResponse, error) {
	switch strings.ToLower(strings.TrimSpace(actionID)) {
	case "checkin", "signin":
		mode := extraString(params, "mode")
		if mode == "" {
			mode = i.signinMode
		}
		if mode != "lucky" || i.client.mode == channelNextEmby {
			mode = "normal"
		}
		today := shanghaiDateKey(i.client.now())
		if extraBoolDefault(params, "skip_if_done_today", false) {
			if lastDate, lastRes := i.store.GetCheckinState(); lastDate == today {
				return &vfsplugin.ActionResponse{
					OK:      true,
					Message: firstNonEmptyString(lastRes, "今日已签到"),
					Data: map[string]any{
						"already_signed": true,
						"skipped_local":  true,
						"mode":           mode,
						"channel":        string(i.client.mode),
						"date":           today,
					},
				}, nil
			}
		}
		res, err := i.client.Signin(ctx, mode == "lucky")
		if err != nil {
			return nil, err
		}

		pointsBalance := 0
		streak := 0
		if me, mErr := i.client.GetMe(ctx); mErr == nil && me != nil {
			pointsBalance = me.User.Points
			streak = me.User.ConsecutiveSignin
		}
		msg := res.Message
		if pointsBalance > 0 && !strings.Contains(msg, "当前积分") {
			msg = fmt.Sprintf("%s，当前积分 %d", msg, pointsBalance)
		}
		i.store.SaveCheckinResult(today, msg)
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: msg,
			Data: map[string]any{
				"already_signed":     !res.CheckedIn,
				"skipped_local":      false,
				"points_delta":       res.Points,
				"points_balance":     pointsBalance,
				"consecutive_signin": streak,
				"mode":               mode,
				"channel":            string(i.client.mode),
				"date":               today,
			},
		}, nil

	case "account_info":
		me, err := i.client.GetMe(ctx)
		if err != nil {
			return nil, err
		}
		wf := me.WeeklyFree
		if wf == nil && (i.client.mode.supportsWeeklyQuota() || i.client.mode.supportsVIPEntitlements()) {
			if qwf, qErr := i.client.GetWeeklyFreeQuota(ctx); qErr == nil && qwf != nil {
				wf = qwf
			}
		}
		lastDate, lastRes := i.store.GetCheckinState()
		data := map[string]any{
			"channel":                  string(i.client.mode),
			"channel_name":             i.client.mode.displayName(),
			"site_base_url":            i.client.baseURLString(),
			"user_id":                  me.User.ID,
			"username":                 me.User.Username,
			"nickname":                 me.User.Nickname,
			"points":                   me.User.Points,
			"vip":                      me.User.VIP,
			"vip_level":                me.User.VIPLevel,
			"vip_until":                me.User.VIPUntil,
			"consecutive_signin":       me.User.ConsecutiveSignin,
			"unlock_count":             me.UnlockCount,
			"cached_unlocked_count":    i.store.UnlockedCount(),
			"today_spent_points":       i.store.TodaySpent(i.client.now()),
			"daily_point_budget":       i.dailyPointBudget,
			"min_points_reserve":       i.minPointsReserve,
			"max_unlock_cost_per_item": i.maxUnlockCostPerItem,
			"auto_unlock_paid":         i.autoUnlockPaid,
			"signin_mode":              i.signinMode,
			"last_checkin_date":        lastDate,
			"last_checkin_result":      lastRes,
			"auth_mode":                i.client.authModeLabel(),
			"supports_share_detail":    i.client.mode.supportsShareDetail(),
		}
		if wf != nil && wf.Known {
			data["weekly_free_limit"] = wf.Limit
			data["weekly_free_used"] = wf.Used
			data["weekly_free_remaining"] = wf.Remaining
			data["weekly_free_unlimited"] = wf.Unlimited
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("当前积分 %d（%s · 连续签到 %d 天）", me.User.Points, i.client.mode.displayName(), me.User.ConsecutiveSignin),
			Data:    data,
		}, nil

	case "relogin":
		if err := i.client.relogin(ctx); err != nil {
			return nil, err
		}
		me, err := i.client.GetMe(ctx)
		if err != nil {
			return nil, err
		}
		userLabel := firstNonEmptyString(me.User.Nickname, me.User.Username, fmt.Sprintf("UID %d", me.User.ID))
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("已刷新影巢（%s）登录态：%s（当前积分 %d）", i.client.mode.displayName(), userLabel, me.User.Points),
			Data: map[string]any{
				"channel":   string(i.client.mode),
				"user_id":   me.User.ID,
				"username":  me.User.Username,
				"nickname":  me.User.Nickname,
				"points":    me.User.Points,
				"auth_mode": i.client.authModeLabel(),
			},
		}, nil

	case "clear_unlock_cache":
		cleared := i.store.ClearUnlocked()
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("已清理 %d 条本地解锁缓存", cleared),
			Data:    map[string]any{"cleared": cleared},
		}, nil

	case "security_check":
		return i.runChannelSecurityCheck(ctx, i.client)

	case "quote_share":
		slug, ok := parseExternalID(firstNonEmptyString(extraString(params, "slug"), extraString(params, "external_id")))
		if !ok {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "请提供有效的资源 slug")
		}
		localCached, hasLocal := i.store.GetUnlocked(slug)
		if !i.client.mode.supportsShareDetail() && hasLocal {
			zero := 0
			return &vfsplugin.ActionResponse{
				OK:      true,
				Message: fmt.Sprintf("该资源已在本地解锁缓存中（%s）", slug),
				Data: map[string]any{
					"slug":                  slug,
					"channel":               string(i.client.mode),
					"supports_share_detail": false,
					"local_unlocked":        true,
					"is_unlocked":           true,
					"is_free_for_user":      true,
					"actual_unlock_points":  zero,
					"title":                 localCached.Title,
					"website":               localCached.Website,
				},
			}, nil
		}
		q, err := i.client.GetShareDetail(ctx, slug)
		if err != nil {
			if hasLocal {
				zero := 0
				return &vfsplugin.ActionResponse{
					OK:      true,
					Message: fmt.Sprintf("该资源已在本地解锁缓存中（%s）", slug),
					Data: map[string]any{
						"slug":                  slug,
						"channel":               string(i.client.mode),
						"supports_share_detail": i.client.mode.supportsShareDetail(),
						"local_unlocked":        true,
						"is_unlocked":           true,
						"is_free_for_user":      true,
						"actual_unlock_points":  zero,
						"title":                 localCached.Title,
						"website":               localCached.Website,
					},
				}, nil
			}
			return nil, err
		}
		data := map[string]any{
			"slug":                  q.Slug,
			"channel":               string(i.client.mode),
			"supports_share_detail": true,
			"local_unlocked":        hasLocal,
			"is_unlocked":           q.IsUnlocked || hasLocal,
		}
		if q.IsFreeForUser != nil {
			data["is_free_for_user"] = *q.IsFreeForUser
		}
		if q.ActualUnlockPoints != nil {
			data["actual_unlock_points"] = *q.ActualUnlockPoints
		}
		if q.UnlockPoints != nil {
			data["unlock_points"] = *q.UnlockPoints
		}
		if q.Resource != nil {
			i.rememberResource(*q.Resource)
			data["title"] = q.Resource.Title
			data["website"] = q.Resource.Website
			data["share_size"] = q.Resource.ShareSize
			if len(q.Resource.VideoResolution) > 0 {
				data["video_resolution"] = q.Resource.VideoResolution
			}
			if len(q.Resource.Source) > 0 {
				data["source"] = q.Resource.Source
			}
			if len(q.Resource.SubtitleLanguage) > 0 {
				data["subtitle_language"] = q.Resource.SubtitleLanguage
			}
			if q.Resource.Remark != "" {
				data["remark"] = q.Resource.Remark
			}
			if q.Resource.TMDBID > 0 {
				data["tmdb_id"] = q.Resource.TMDBID
			}
			if q.Resource.MediaType != "" {
				data["media_type"] = q.Resource.MediaType
			}
			if q.Resource.UnlockedUsersCount > 0 {
				data["unlocked_users_count"] = q.Resource.UnlockedUsersCount
			}
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("询价完成（%s）", slug),
			Data:    data,
		}, nil

	case "rss_feed":
		feedKey := firstNonEmptyString(extraString(params, "feed"), rssFeedMostUnlocked)
		website := extraString(params, "website")
		mediaType := extraString(params, "media_type")
		force := extraBoolDefault(params, "force", false)
		res, cached, err := i.fetchOfficialRSS(ctx, feedKey, website, mediaType, force)
		if err != nil {
			return nil, err
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: formatRSSFeedSummary(res),
			Data: map[string]any{
				"feed":                  res.Feed,
				"title":                 res.Title,
				"description":           res.Description,
				"feed_url":              res.FeedURL,
				"last_build_date":       res.LastBuildDate,
				"website":               res.Website,
				"media_type":            res.MediaType,
				"fetched_at":            res.FetchedAt,
				"cached":                cached,
				"count":                 len(res.Items),
				"channel":               string(i.client.mode),
				"supports_share_detail": i.client.mode.supportsShareDetail(),
				"items":                 res.Items,
			},
		}, nil

	case "unlock_share":
		slug, ok := parseExternalID(firstNonEmptyString(extraString(params, "slug"), extraString(params, "external_id")))
		if !ok {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "请提供有效的资源 slug")
		}
		allowPaid := extraBoolDefault(params, "allow_paid", true)
		payload, err := i.FetchSourcePayload(ctx, vfsplugin.SourcePayloadRequest{
			ExternalID:      formatExternalID(slug),
			AllowPaidUnlock: allowPaid,
		})
		if err != nil {
			return nil, err
		}
		msg := "解锁成功"
		if payload.AlreadyUnlocked {
			msg = "已获取已解锁链接（0 积分）"
		} else if payload.CostPoints > 0 {
			msg = fmt.Sprintf("解锁成功（消耗 %d 积分）", payload.CostPoints)
		} else {
			msg = "解锁成功（免费 / 周免）"
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: msg,
			Data: map[string]any{
				"slug":             slug,
				"kind":             payload.Kind,
				"url":              payload.URL,
				"magnet":           payload.Magnet,
				"receive_code":     payload.ReceiveCode,
				"cost_points":      payload.CostPoints,
				"already_unlocked": payload.AlreadyUnlocked,
				"channel":          string(i.client.mode),
			},
		}, nil

	case "revoke_auth":
		if err := i.client.RevokeAuth(ctx); err != nil {
			return nil, err
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("已撤销 %s 的上游授权", i.client.mode.displayName()),
			Data:    map[string]any{"channel": string(i.client.mode), "revoked": true},
		}, nil

	case "symedia_proxy_authorize_url":
		cli := i.client
		if cli.mode != channelSymedia {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "当前实例渠道为 %s，请使用一键登录影巢账号完成授权", cli.mode.displayName())
		}
		callback := firstNonEmptyString(extraString(params, "callback_url"), extraString(params, "callback"), i.symediaProxyCallbackURL)
		if callback == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "请先配置「Symedia 代理 OAuth 回调地址」或传入参数 callback_url")
		}
		authorizeURL, state, err := cli.startOAuth(ctx, callback)
		if err != nil {
			return nil, err
		}
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: "已生成影巢 OAuth 授权链接，请在浏览器打开并登录确认；授权完成后浏览器会带着 userid / proxy_user_key 等参数跳转到回调地址",
			Data: map[string]any{
				"authorize_url": authorizeURL,
				"state":         state,
				"callback":      callback,
			},
		}, nil

	case "symedia_proxy_complete_auth":
		cli := i.client
		userID, userKey, refreshExpiresAt, username := parseSymediaProxyCallbackParams(params)
		if userID == "" || userKey == "" {
			return nil, vfsplugin.NewError(vfsplugin.ErrCodeBadRequest, "缺少 userid 或 proxy_user_key（可传入完整 callback_url 或分别填写参数）")
		}
		cli.setAccount(userID, userKey, refreshExpiresAt, username)
		data := map[string]any{
			"userid":             userID,
			"username":           username,
			"refresh_expires_at": refreshExpiresAt,
			"auth_mode":          cli.authModeLabel(),
		}
		me, verr := cli.GetMe(ctx)
		if verr != nil {
			return &vfsplugin.ActionResponse{
				OK:      true,
				Message: fmt.Sprintf("已保存 Symedia 代理授权信息（userid=%s），但账号验证失败: %v", userID, verr),
				Data:    data,
			}, nil
		}
		data["user_id"] = me.User.ID
		data["nickname"] = me.User.Nickname
		data["points"] = me.User.Points
		userLabel := firstNonEmptyString(me.User.Nickname, me.User.Username, fmt.Sprintf("UID %d", me.User.ID))
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("Symedia 代理授权已保存并验证成功：%s（当前积分 %d）", userLabel, me.User.Points),
			Data:    data,
		}, nil

	default:
		return nil, vfsplugin.NewError(vfsplugin.ErrCodeUnsupported, "不支持的影巢动作: %s", actionID)
	}
}

func parseSymediaProxyCallbackParams(params map[string]any) (userID, userKey, refreshExpiresAt, username string) {
	rawURL := firstNonEmptyString(extraString(params, "callback_url"), extraString(params, "url"))
	if rawURL != "" {
		if u, err := neturl.Parse(rawURL); err == nil {
			q := u.Query()
			userID = firstNonEmptyString(q.Get("userid"), q.Get("user_id"), q.Get("userId"), q.Get("symedia_user_id"), q.Get("uid"), q.Get("id"))
			userKey = firstNonEmptyString(q.Get("proxy_user_key"), q.Get("proxyUserKey"), q.Get("user_key"), q.Get("userKey"), q.Get("key"))
			refreshExpiresAt = q.Get("refresh_expires_at")
			username = firstNonEmptyString(q.Get("username"), q.Get("name"), q.Get("nickname"), q.Get("display_name"), q.Get("displayName"))
		}
	}
	if v := firstNonEmptyString(extraString(params, "userid"), extraString(params, "user_id"), extraString(params, "userId"), extraString(params, "symedia_user_id"), extraString(params, "uid")); v != "" {
		userID = v
	}
	if v := firstNonEmptyString(extraString(params, "proxy_user_key"), extraString(params, "proxyUserKey"), extraString(params, "user_key"), extraString(params, "userKey"), extraString(params, "key")); v != "" {
		userKey = v
	}
	if v := extraString(params, "refresh_expires_at"); v != "" {
		refreshExpiresAt = v
	}
	if v := firstNonEmptyString(extraString(params, "username"), extraString(params, "nickname"), extraString(params, "display_name")); v != "" {
		username = v
	}
	return strings.TrimSpace(userID), strings.TrimSpace(userKey), strings.TrimSpace(refreshExpiresAt), strings.TrimSpace(username)
}

func (i *hdhiveInstance) runChannelSecurityCheck(ctx context.Context, cli *re0Client) (*vfsplugin.ActionResponse, error) {
	start := time.Now()
	ping, err := cli.Ping(ctx)
	if err != nil {
		return &vfsplugin.ActionResponse{
			OK:      false,
			Message: fmt.Sprintf("%s Ping 失败: %v", cli.mode.displayName(), err),
			Data: map[string]any{
				"channel":       string(cli.mode),
				"symedia_proxy": cli.mode == channelSymedia,
				"ping":          false,
			},
		}, nil
	}
	out := map[string]any{
		"channel":       string(cli.mode),
		"channel_name":  cli.mode.displayName(),
		"symedia_proxy": cli.mode == channelSymedia,
		"ping":          true,
		"latency_ms":    time.Since(start).Milliseconds(),
	}
	if appName := toStr(firstOf(ping, "name", "app_name")); appName != "" {
		out["app_name"] = appName
	}
	me, err := cli.GetMe(ctx)
	if err != nil {
		out["account"] = false
		out["account_error"] = err.Error()
		return &vfsplugin.ActionResponse{
			OK:      true,
			Message: fmt.Sprintf("%s 连接正常，但影巢账号验证失败: %v", cli.mode.displayName(), err),
			Data:    out,
		}, nil
	}
	userLabel := firstNonEmptyString(me.User.Nickname, me.User.Username, fmt.Sprintf("UID %d", me.User.ID))
	out["account"] = true
	out["user_id"] = me.User.ID
	out["username"] = me.User.Username
	out["nickname"] = me.User.Nickname
	out["points"] = me.User.Points
	out["auth_mode"] = cli.authModeLabel()
	return &vfsplugin.ActionResponse{
		OK:      true,
		Message: fmt.Sprintf("%s 连接正常：%s，当前积分 %d", cli.mode.displayName(), userLabel, me.User.Points),
		Data:    out,
	}, nil
}

func shortID(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 12 {
		return s
	}
	return s[:8] + "…"
}

func extraString(m map[string]any, key string) string {
	if len(m) == 0 {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func extraInt(m map[string]any, key string) int {
	return extraIntDefault(m, key, 0)
}

func extraIntDefault(m map[string]any, key string, def int) int {
	if len(m) == 0 {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	default:
		if parsed, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v))); err == nil {
			return parsed
		}
		return def
	}
}

func extraFloatDefault(m map[string]any, key string, def float64) float64 {
	if len(m) == 0 {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	default:
		if parsed, err := strconv.ParseFloat(strings.TrimSpace(fmt.Sprint(v)), 64); err == nil {
			return parsed
		}
		return def
	}
}

func extraBoolDefault(m map[string]any, key string, def bool) bool {
	if len(m) == 0 {
		return def
	}
	v, ok := m[key]
	if !ok || v == nil {
		return def
	}
	switch b := v.(type) {
	case bool:
		return b
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "true", "1", "yes", "on":
			return true
		case "false", "0", "no", "off":
			return false
		default:
			return def
		}
	case int:
		return b != 0
	case float64:
		return b != 0
	default:
		return def
	}
}

func main() {
	vfsplugin.ServeCLI(&HdhivePlugin{})
}
