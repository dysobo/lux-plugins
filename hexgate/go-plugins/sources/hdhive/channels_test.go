package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

func TestChannelModeParseAndCapabilities(t *testing.T) {
	cases := map[string]channelMode{
		"n":               channelNextEmby,
		"Symedia":         channelSymedia,
		"CMS_PROXY":       channelCMS,
		"渠道e":             channelEmbyToolkit,
		"onestrm":         channelOneStrm,
		"tgto123":         channelTGTO123,
		"embypulse_relay": channelEmbyPulse,
	}
	for raw, want := range cases {
		if got := parseChannelMode(raw); got != want {
			t.Errorf("parseChannelMode(%q) = %q, want %q", raw, got, want)
		}
		if !isValidChannelMode(raw) {
			t.Errorf("isValidChannelMode(%q) = false, want true", raw)
		}
	}
	if isValidChannelMode("unknown_channel_xyz") {
		t.Error("expected unknown_channel_xyz to be invalid")
	}
	for _, m := range []channelMode{channelNextEmby, channelSymedia, channelTGTO123, channelEmbyPulse} {
		if !m.supportsShareDetail() {
			t.Errorf("expected %s to support share detail", m)
		}
	}
	for _, m := range []channelMode{channelCMS, channelEmbyToolkit, channelOneStrm} {
		if m.supportsShareDetail() {
			t.Errorf("expected %s NOT to support share detail", m)
		}
	}
}

// 与官方 re0-channels-bundle/reference/python/test_re0_channels.py 逐字节对齐。
func TestChannelSOfficialHKDFAndSignatureVectors(t *testing.T) {
	secret := "test-proxy-secret"
	clientNonce := "client-nonce-for-hkdf"
	serverNonce := "server-nonce-for-hkdf"

	sessionKey := symediaSessionKey(secret, clientNonce, serverNonce)
	wantKey := "735408a4dffc0badeb9d6cea807fed0846d8c981b6bfc428c68373d60b2acf28"
	if got := hex.EncodeToString(sessionKey); got != wantKey {
		t.Fatalf("symediaSessionKey hex = %s, want %s", got, wantKey)
	}

	emptyHash := sha256Hex(nil)
	sig := symediaRequestSignature(
		sessionKey,
		"POST",
		"/api/v1/oauth/start?callback=https%3A%2F%2Fexample.test%2Fcb",
		"probe-session",
		1,
		emptyHash,
		"",
	)
	wantSig := "2ac833dec76009c9da041a57c44c7782f85d9e674fdb3a7c5699a33127fd7392"
	if sig != wantSig {
		t.Fatalf("symediaRequestSignature = %s, want %s", sig, wantSig)
	}

	mapped, err := symediaMapOpenAPIPath("u-1", "k-1", "/api/open/checkin")
	if err != nil || mapped != "/api/v1/open/u-1/checkin" {
		t.Fatalf("symediaMapOpenAPIPath checkin = %q err=%v", mapped, err)
	}
	if !symediaLooksLikeProxyAuthError([]byte(`{"message":"invalid signature"}`)) {
		t.Fatal("expected invalid signature to be proxy auth error")
	}
	if symediaLooksLikeProxyAuthError([]byte(`{"message":"VIP required"}`)) {
		t.Fatal("expected VIP required NOT to be proxy auth error")
	}
	if err := validateSymediaBaseURL("http://hdhive.symedia.top"); err == nil {
		t.Fatal("expected non-HTTPS Symedia base URL to fail")
	}
	if err := validateSymediaBaseURL("http://127.0.0.1:8080"); err != nil {
		t.Fatalf("expected loopback HTTP Symedia URL to pass, got %v", err)
	}
}

func TestChannelTSecretDecodeCanonicalAndOAuthURL(t *testing.T) {
	secret, err := tgto123DecodeSecret()
	if err != nil {
		t.Fatalf("tgto123DecodeSecret: %v", err)
	}
	if len(secret) != 86 {
		t.Fatalf("tgto123 secret len = %d, want 86", len(secret))
	}
	zeroBytes(secret)

	if got := tgto123CanonicalQueryString("b=2&a=1&b=1"); got != "a=1&b=1&b=2" {
		t.Fatalf("canonical query = %q, want a=1&b=1&b=2", got)
	}

	installID, openURL, err := tgto123StartOAuthURL("", defaultTGTO123BaseURL, 1_700_000_000, "fixed-nonce-1234")
	if err != nil {
		t.Fatalf("tgto123StartOAuthURL: %v", err)
	}
	if !strings.HasPrefix(installID, "inst_") {
		t.Fatalf("installID = %q, want prefix inst_", installID)
	}
	if !strings.HasPrefix(openURL, defaultTGTO123BaseURL+"/auth/start?") {
		t.Fatalf("openURL = %q", openURL)
	}
	if !strings.Contains(openURL, "ts=1700000000") || strings.Contains(openURL, "timestamp=") {
		t.Fatalf("openURL must use ts= and never timestamp=: %q", openURL)
	}
	idx := strings.LastIndex(openURL, "&sig=")
	if idx < 0 {
		t.Fatalf("missing &sig= in %q", openURL)
	}
	withoutSig := openURL[:idx]
	gotSig := openURL[idx+len("&sig="):]
	pathAndQuery := strings.TrimPrefix(withoutSig, defaultTGTO123BaseURL)
	canonical := tgto123CanonicalRequest(http.MethodGet, pathAndQuery, installID, "1700000000", "fixed-nonce-1234", nil)
	wantSig, err := tgto123SignCanonical(canonical)
	if err != nil || gotSig != wantSig {
		t.Fatalf("tgto123 sig = %q, want %q err=%v", gotSig, wantSig, err)
	}

	// AUTH_REQUIRED -> reauth_required
	_, _, dErr := decodeChannelResponse(channelTGTO123, http.StatusUnauthorized, []byte(`{"success":false,"code":"AUTH_REQUIRED"}`), 0, false)
	var apiErr *openAPIError
	if !errors.As(dErr, &apiErr) || apiErr.ErrorClass != "reauth_required" {
		t.Fatalf("expected reauth_required, got %+v", dErr)
	}

	// /api/token/status preserves top-level fields without clobbering array data
	mergedRaw, _, err := decodeChannelResponse(
		channelTGTO123,
		http.StatusOK,
		[]byte(`{"success":true,"has_access_token":false,"auth_required":true,"data":{"expires_at":1700003600}}`),
		0,
		false,
	)
	if err != nil {
		t.Fatalf("decode merged status: %v", err)
	}
	var merged map[string]any
	_ = json.Unmarshal(mergedRaw, &merged)
	if merged["has_access_token"] != false || merged["auth_required"] != true || toInt64(merged["expires_at"]) != 1700003600 {
		t.Fatalf("unexpected merged status: %+v", merged)
	}

	arrRaw, _, err := decodeChannelResponse(channelTGTO123, http.StatusOK, []byte(`{"success":true,"data":[{"slug":"s1"}]}`), 0, false)
	if err != nil {
		t.Fatalf("decode array: %v", err)
	}
	var arr []map[string]any
	if err := json.Unmarshal(arrRaw, &arr); err != nil || len(arr) != 1 || arr[0]["slug"] != "s1" {
		t.Fatalf("unexpected array decode: %s", string(arrRaw))
	}
}

func TestChannelOHMACAndNestedResponseUnwrap(t *testing.T) {
	body := []byte(`{"sdk_account_id":"kino-acc-1"}`)
	hdrs, err := onestrmBuildHeaders("/api/onestrm/oauth/start", body, 1_700_000_000, "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("onestrmBuildHeaders: %v", err)
	}
	digest := hdrs.Get("x-onestrm-body-sha256")
	if digest != sha256Hex(body) {
		t.Fatalf("digest = %q, want %q", digest, sha256Hex(body))
	}
	canonical := "POST\n/api/onestrm/oauth/start\n" + oneStrmProjectID + "\n1700000000\n0123456789abcdef0123456789abcdef\n" + digest
	wantSig := hmacSHA256Hex([]byte(oneStrmProjectSecret), []byte(canonical))
	if got := hdrs.Get("x-onestrm-signature"); got != wantSig {
		t.Fatalf("onestrm signature = %q, want %q", got, wantSig)
	}
	hdrJSON, _ := json.Marshal(hdrs)
	if strings.Contains(string(hdrJSON), oneStrmProjectSecret) {
		t.Fatal("onestrm secret must never be transmitted in headers")
	}

	unwrapped, _, err := decodeChannelResponse(
		channelOneStrm,
		http.StatusOK,
		[]byte(`{"success":true,"data":{"response":{"success":true,"data":[{"slug":"o1"}]}}}`),
		0,
		false,
	)
	if err != nil {
		t.Fatalf("decode nested response: %v", err)
	}
	var arr []map[string]any
	if err := json.Unmarshal(unwrapped, &arr); err != nil || len(arr) != 1 || arr[0]["slug"] != "o1" {
		t.Fatalf("unexpected unwrapped response: %s", string(unwrapped))
	}
	if !onestrmIsAuthorized(map[string]any{"account": map[string]any{"status": "Authorized"}}) {
		t.Fatal("expected nested account.status=Authorized to be authorized")
	}
}

func TestChannelNCEPProtocolsAndEmbyPulseRefreshReplay(t *testing.T) {
	// NextEmby authorize URL
	nURL, err := buildDirectAuthorizeURL(channelNextEmby, "https://app.test/cb", "deadbeef", "", "")
	if err != nil || !strings.Contains(nURL, "target_url=https%3A%2F%2Fapp.test%2Fcb%2Fdeadbeef") {
		t.Fatalf("nextemby url = %q err=%v", nURL, err)
	}

	// EmbyPulse callback URL validation
	if err := validateEmbyPulseCallbackURL("https://app.test/wrong/callback", ""); err == nil {
		t.Fatal("expected EmbyPulse wrong callback path to fail")
	}
	if err := validateEmbyPulseCallbackURL("https://app.test/api/plugins/hdhive/oauth/callback?k=1", ""); err != nil {
		t.Fatalf("expected EmbyPulse valid callback path to pass, got %v", err)
	}

	// EmbyPulse 401 TOKEN_EXPIRED -> refresh_required + single-flight refresh & 1x replay
	var (
		refreshCalls atomic.Int32
		meCalls      atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "" {
			t.Errorf("EmbyPulse must NEVER send X-API-Key, got %q", r.Header.Get("X-API-Key"))
		}
		switch r.URL.Path {
		case "/hdhive/api/me":
			meCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer fresh-token-p" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"code":"TOKEN_EXPIRED","message":"expired"}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":99,"username":"pulse_u","points":123}}`))
		case "/hdhive/oauth/refresh":
			refreshCalls.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["refresh_token"] != "ref-old-p" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"access_token":"fresh-token-p","refresh_token":"ref-new-p","expires_in":3600}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store := newStateStore("", "pulse-refresh")
	cli := newRE0Client(re0ClientOptions{
		Mode:       channelEmbyPulse,
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Store:      store,
		Creds: ChannelCredentials{
			Channel:      string(channelEmbyPulse),
			AccessToken:  "stale-token-p",
			RefreshToken: "ref-old-p",
		},
	})

	// 并发两次 GetMe：单飞刷新只触发 1 次 /hdhive/oauth/refresh
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			me, err := cli.GetMe(context.Background())
			if err != nil {
				errs[idx] = err
				return
			}
			if me.User.Points != 123 {
				errs[idx] = errors.New("unexpected points")
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent GetMe[%d] failed: %v", i, err)
		}
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected single-flight refresh = 1, got %d", refreshCalls.Load())
	}
	if creds := cli.getCreds(); creds.AccessToken != "fresh-token-p" || creds.RefreshToken != "ref-new-p" {
		t.Fatalf("creds not updated after refresh: %+v", creds)
	}
}

func TestChannelNextEmbyAndCMSAndEmbyToolkitLiveMocks(t *testing.T) {
	// NextEmby: X-API-Key + Bearer + empty checkin body
	nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != defaultNextEmbyAPIKey || r.Header.Get("Authorization") != "Bearer tok-n" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/open/checkin":
			raw, _ := io.ReadAll(r.Body)
			if len(strings.TrimSpace(string(raw))) > 0 {
				t.Errorf("NextEmby checkin must send empty body, got %q", string(raw))
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"checked_in":true,"points":7,"message":"签到+7"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer nSrv.Close()
	nCli := newRE0Client(re0ClientOptions{
		Mode:       channelNextEmby,
		BaseURL:    nSrv.URL,
		HTTPClient: nSrv.Client(),
		Creds:      ChannelCredentials{AccessToken: "tok-n"},
	})
	sr, err := nCli.Signin(context.Background(), true)
	if err != nil || !sr.CheckedIn || sr.Points != 7 {
		t.Fatalf("NextEmby signin failed: %+v err=%v", sr, err)
	}

	// CMS: all POST + access_token in body
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["access_token"] != "tok-c" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/hdhive/resources":
			if body["resource_type"] != "movie" || body["tmdb_id"] != "603" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":[{"slug":"cms-s1","title":"Matrix","website":"115","unlock_points":0}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer cSrv.Close()
	cCli := newRE0Client(re0ClientOptions{
		Mode:       channelCMS,
		BaseURL:    cSrv.URL,
		HTTPClient: cSrv.Client(),
		Creds:      ChannelCredentials{AccessToken: "tok-c"},
	})
	items, total, err := cCli.listResources(context.Background(), "movie", 603, 1)
	if err != nil || total != 1 || len(items) != 1 || items[0].Slug != "cms-s1" {
		t.Fatalf("CMS listResources failed: items=%+v total=%d err=%v", items, total, err)
	}

	// EmbyToolkit: x-etk-instance-id + x-etk-instance-secret
	eSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-etk-instance-id") != "etk-1" || r.Header.Get("x-etk-instance-secret") != "sec-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/hdhive/me" {
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":7,"username":"etk_u","points":42}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer eSrv.Close()
	eCli := newRE0Client(re0ClientOptions{
		Mode:       channelEmbyToolkit,
		BaseURL:    eSrv.URL,
		HTTPClient: eSrv.Client(),
		Creds:      ChannelCredentials{InstanceID: "etk-1", InstanceSecret: "sec-1"},
	})
	me, err := eCli.GetMe(context.Background())
	if err != nil || me.User.Points != 42 {
		t.Fatalf("EmbyToolkit GetMe failed: %+v err=%v", me, err)
	}
}

func TestLinkAndRetryAfterParsers(t *testing.T) {
	sc, pwd, ok := parse115ShareURL("https://115cdn.com/s/sw3abc123?password=wxyz")
	if !ok || sc != "sw3abc123" || pwd != "wxyz" {
		t.Fatalf("parse115 query failed: %q %q %v", sc, pwd, ok)
	}
	sc, pwd, ok = parse115ShareURL("https://115.com/s/abc123#9k2m")
	if !ok || sc != "abc123" || pwd != "9k2m" {
		t.Fatalf("parse115 fragment failed: %q %q %v", sc, pwd, ok)
	}
	if _, _, ok := parse115ShareURL("https://evil.com/s/abc123"); ok {
		t.Fatal("evil host must not match 115 allowlist")
	}

	ed, ok := normalizeED2K("ED2K://|FILE|Movie%2F2024.mkv|1024|AABBCCDDEEFF00112233445566778899?pwd=123")
	if !ok || ed != "ed2k://|file|Movie_2024.mkv|1024|aabbccddeeff00112233445566778899|/" {
		t.Fatalf("normalizeED2K = %q ok=%v", ed, ok)
	}
	if !validateMagnet("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567") {
		t.Fatal("valid 40-hex magnet rejected")
	}
	if validateMagnet("magnet:?xt=urn:btih:invalid") {
		t.Fatal("invalid magnet accepted")
	}
	if got := extractRetryAfterFromText("请求过快，请 120 秒后再试"); got != 120 {
		t.Fatalf("retry seconds = %d, want 120", got)
	}
	if got := extractRetryAfterFromText("cooldown 5 分钟"); got != 300 {
		t.Fatalf("retry minutes = %d, want 300", got)
	}
}

func TestBillingGuardrailsQuoteWeeklyFreeAndRecovery(t *testing.T) {
	var unlockCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/open/me":
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":10,"username":"u","points":100,"is_vip":true,"weekly_free_limit":5,"weekly_free_used":1,"weekly_free_remaining":4}}`))
		case "/api/open/shares/slug-not-free":
			// 明确返回 is_free_for_user=false 且 actual_unlock_points=12：即使有周免额度也不得当免费放行！
			_, _ = w.Write([]byte(`{"success":true,"data":{"slug":"slug-not-free","title":"Paid Movie","website":"115","unlock_points":12,"actual_unlock_points":12,"is_free_for_user":false,"is_unlocked":false}}`))
		case "/api/open/shares/slug-parse-fail":
			_, _ = w.Write([]byte(`{"success":true,"data":{"slug":"slug-parse-fail","title":"Free Broken","website":"115","unlock_points":0,"actual_unlock_points":0,"is_free_for_user":true,"is_unlocked":false}}`))
		case "/api/open/resources/unlock":
			unlockCalls.Add(1)
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["slug"] == "slug-parse-fail" {
				// 200 但响应里不含可解析链接 -> 写入 unlock_recovery，第二次调用绝不再次扣分！
				_, _ = w.Write([]byte(`{"success":true,"data":{"raw_note":"no-link-here"}}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"message":"boom"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store := newStateStore(t.TempDir(), "billing-guard")
	cli := newRE0Client(re0ClientOptions{
		Mode:       channelNextEmby,
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Store:      store,
		Creds:      ChannelCredentials{AccessToken: "tok-n"},
	})
	inst := &hdhiveInstance{
		client:               cli,
		store:                store,
		autoUnlockPaid:       false, // 关闭自动付费解锁
		maxUnlockCostPerItem: 10,
		dailyPointBudget:     30,
		minPointsReserve:     50,
		maxUnlocksPerMin:     10,
		includeOffline:       true,
		knownResources:       map[string]hdhResource{},
	}

	// 1) 三态护栏：is_free_for_user=false + actual_unlock_points=12 -> 即使账号有周免额度，自动解锁必须拒绝且 0 次调用 /unlock！
	_, err := inst.FetchSourcePayload(context.Background(), vfsplugin.SourcePayloadRequest{
		ExternalID:      "hdhive:slug-not-free",
		AllowPaidUnlock: false,
	})
	if err == nil {
		t.Fatal("expected auto unlock to refuse paid share even when user has weekly free quota")
	}
	if unlockCalls.Load() != 0 {
		t.Fatalf("expected 0 unlock calls when guard blocks, got %d", unlockCalls.Load())
	}

	// 2) 解锁恢复表：首次 200 但提取链接失败 -> 写入 unlock_recovery；二次请求直接命中恢复表而不重发 /unlock！
	_, err1 := inst.FetchSourcePayload(context.Background(), vfsplugin.SourcePayloadRequest{
		ExternalID:      "hdhive:slug-parse-fail",
		AllowPaidUnlock: true,
	})
	if err1 == nil {
		t.Fatal("expected parse error on broken unlock response")
	}
	if unlockCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 unlock call, got %d", unlockCalls.Load())
	}
	if _, ok := store.GetUnlockRecovery("slug-parse-fail"); !ok {
		t.Fatal("expected unlock_recovery record to be saved")
	}
	_, err2 := inst.FetchSourcePayload(context.Background(), vfsplugin.SourcePayloadRequest{
		ExternalID:      "hdhive:slug-parse-fail",
		AllowPaidUnlock: true,
	})
	if err2 == nil || !strings.Contains(err2.Error(), "恢复表") {
		t.Fatalf("expected second call to hit recovery record without recharging, got %v", err2)
	}
	if unlockCalls.Load() != 1 {
		t.Fatalf("expected NO second upstream unlock call, got %d", unlockCalls.Load())
	}
}
