package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dysobo/lux-plugins/hexgate/go-plugins/sdk/vfsplugin"
)

const symediaTestSecret = "test-proxy-secret"

func TestSymediaProofAndHKDFVectors(t *testing.T) {
	if got := symediaProof(defaultSymediaProxySecret, "client", "test-nonce-123"); got != "6b52472ef643d24fb416895218f18b770a63224209d4e690fa7c21bffe07dec5" {
		t.Fatalf("client proof = %s", got)
	}
	if got := symediaProof(defaultSymediaProxySecret, "server", "test-nonce-123"); got != "997411149e8a34e3b72e44bc3a0afde023d85853674b6fe42ff5a446feeae0ea" {
		t.Fatalf("server proof = %s", got)
	}
	if got := hex.EncodeToString(symediaHKDFSHA256([]byte("secret-key"), []byte("salt-123"), []byte("info-xyz"), 32)); got != "55e2bd1748c4ee9f3cb86db88d80648428d761c6c95e091073920d17b1af2f9b" {
		t.Fatalf("hkdf = %s", got)
	}
}

func TestSymediaProxyClientProtocol(t *testing.T) {
	var clientNonce, serverNonce, sessionID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/auth/session":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			clientNonce = body["client_nonce"]
			serverNonce = "server-nonce-123"
			sessionID = "session-123"
			if clientNonce == "" || body["client_proof"] != symediaProof(symediaTestSecret, "client", clientNonce) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"密钥错误或签名无效","success":false}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"session_id":"session-123","server_nonce":"server-nonce-123","server_proof":"` + symediaProof(symediaTestSecret, "server", serverNonce) + `","expires_in":3600}}`))
		default:
			rawBody, _ := io.ReadAll(r.Body)
			bodyHash := sha256Hex(rawBody)
			sid := r.Header.Get("X-Proxy-Session")
			seq := r.Header.Get("X-Proxy-Sequence")
			userKey := r.Header.Get("X-Proxy-User-Key")
			if sid != sessionID || userKey != "ukey-123" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"密钥错误或签名无效","success":false}`))
				return
			}
			salt := []byte("hdhive-openproxy-session:" + clientNonce + ":" + serverNonce)
			key := symediaHKDFSHA256([]byte(symediaTestSecret), salt, []byte("hdhive-openproxy-session-key"), 32)
			msg := strings.Join([]string{r.Method, r.URL.RequestURI(), sid, seq, bodyHash, userKey}, "\n")
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(msg))
			expectedSig := hex.EncodeToString(mac.Sum(nil))
			if r.Header.Get("X-Proxy-Body-SHA256") != bodyHash || r.Header.Get("X-Proxy-Signature") != expectedSig {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"密钥错误或签名无效","success":false}`))
				return
			}
			switch r.URL.Path {
			case "/api/v1/open/31321/me":
				_, _ = w.Write([]byte(`{"success":true,"code":"200","data":{"id":31321,"username":"u1","nickname":"nick","points":9,"level":"forever_vip","checked_in_today":true}}`))
			case "/api/v1/oauth/start":
				if r.URL.Query().Get("callback") != "http://localhost/cb" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"message":"callback is required","success":false}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"authorize_url":"https://re0.me/openapi/authorize?client_id=app_test","state":"state-1"}`))
			case "/api/v1/open/31321/resources/unlock":
				var req map[string]string
				_ = json.Unmarshal(rawBody, &req)
				if req["slug"] != "slug-1" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"success":false,"message":"bad slug"}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"code":"200","message":"解锁成功","data":{"url":"https://pan.example.com/s/abc","access_code":"xy12","full_url":"https://pan.example.com/s/abc?pwd=xy12","already_owned":false}}`))
			case "/api/v1/open/31321/checkin":
				var req map[string]any
				_ = json.Unmarshal(rawBody, &req)
				if v, ok := req["is_gambler"].(bool); !ok || v {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"success":false,"message":"unexpected is_gambler"}`))
					return
				}
				_, _ = w.Write([]byte(`{"success":true,"code":"200","message":"签到成功","data":{"checked_in":true,"points":6}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}
	}))
	defer srv.Close()

	store := newStateStore("", "symedia-protocol")
	cli := newSymediaProxyClient(srv.URL, symediaTestSecret, "31321", "ukey-123", defaultUserAgent, srv.Client(), store, 0)

	me, err := cli.GetMe(context.Background())
	if err != nil {
		t.Fatalf("GetMe: %v", err)
	}
	if me.User.ID != 31321 || me.User.Points != 9 || !me.User.VIP {
		t.Fatalf("unexpected user: %+v", me.User)
	}

	authURL, state, err := cli.startOAuth(context.Background(), "http://localhost/cb")
	if err != nil {
		t.Fatalf("startOAuth: %v", err)
	}
	if !strings.Contains(authURL, "client_id=app_test") || state != "state-1" {
		t.Fatalf("oauth result: %q %q", authURL, state)
	}

	unlocked, err := cli.unlockResource(context.Background(), "slug-1")
	if err != nil {
		t.Fatalf("unlockResource: %v", err)
	}
	if unlocked.URL != "https://pan.example.com/s/abc" || unlocked.AccessCode != "xy12" {
		t.Fatalf("unexpected unlock: %+v", unlocked)
	}

	signed, err := cli.Signin(context.Background(), false)
	if err != nil {
		t.Fatalf("Signin: %v", err)
	}
	if !signed.CheckedIn || signed.Points != 6 {
		t.Fatalf("unexpected signin: %+v", signed)
	}
}

func TestParseSymediaProxyCallbackParams(t *testing.T) {
	id, key, refresh, username := parseSymediaProxyCallbackParams(map[string]any{
		"callback_url": "https://hexgate.local/oauth/callback?userid=31321&proxy_user_key=ukey-1&refresh_expires_at=2027-01-01T00%3A00%3A00Z&username=hello",
	})
	if id != "31321" || key != "ukey-1" || refresh != "2027-01-01T00:00:00Z" || username != "hello" {
		t.Fatalf("parsed callback params wrong: %q %q %q %q", id, key, refresh, username)
	}
	id, key, _, _ = parseSymediaProxyCallbackParams(map[string]any{"userid": "1", "proxy_user_key": "k"})
	if id != "1" || key != "k" {
		t.Fatalf("direct params wrong: %q %q", id, key)
	}
}

func TestSymediaProxyBuildInstance(t *testing.T) {
	p := &HdhivePlugin{}
	p.SetStateDir(t.TempDir())
	inst, err := p.BuildInstance(context.Background(), vfsplugin.InstanceConfig{
		ID: "symedia-proxy-build", BaseURL: defaultBaseURL,
		Extra: map[string]any{
			"auth_mode":                  "symedia_proxy",
			"symedia_proxy_base_url":     defaultSymediaProxyBaseURL,
			"symedia_proxy_callback_url": "http://localhost:2084/api/plugins/hdhive/oauth/callback",
		},
	})
	if err != nil {
		t.Fatalf("BuildInstance symedia_proxy: %v", err)
	}
	h, ok := inst.(*hdhiveInstance)
	if !ok {
		t.Fatalf("unexpected instance type %T", inst)
	}
	cli := h.client
	if cli.baseURL != defaultSymediaProxyBaseURL || cli.secret != defaultSymediaProxySecret {
		t.Fatalf("proxy defaults not applied: base=%q secret_len=%d", cli.baseURL, len(cli.secret))
	}
	if h.symediaProxyCallbackURL != "http://localhost:2084/api/plugins/hdhive/oauth/callback" {
		t.Fatalf("callback url = %q", h.symediaProxyCallbackURL)
	}
	if cli.authModeLabel() != "Symedia 代理（缺少授权）" {
		t.Fatalf("auth label = %q", cli.authModeLabel())
	}
}

func TestManifestOnlySymediaProxyMode(t *testing.T) {
	m := (&HdhivePlugin{}).Manifest()
	fields := map[string]bool{}
	for _, f := range m.ConfigSchema.Fields {
		fields[f.Key] = true
	}
	for _, key := range []string{"base_url", "symedia_proxy_base_url", "symedia_proxy_secret", "symedia_proxy_userid", "symedia_proxy_user_key", "symedia_proxy_callback_url"} {
		if !fields[key] {
			t.Errorf("manifest missing proxy field %q", key)
		}
	}
	for _, key := range []string{"username", "password", "token", "bind_secret", "auth_mode", "openapi_client_id", "openapi_app_secret", "openapi_access_token", "openapi_refresh_token"} {
		if fields[key] {
			t.Errorf("legacy field %q should be removed", key)
		}
	}
	actions := map[string]bool{}
	for _, a := range m.Actions {
		actions[a.ID] = true
	}
	for _, id := range []string{"symedia_proxy_authorize_url", "symedia_proxy_complete_auth", "checkin", "account_info", "security_check"} {
		if !actions[id] {
			t.Errorf("manifest missing action %q", id)
		}
	}
	for _, id := range []string{"openapi_authorize_url", "openapi_exchange_code"} {
		if actions[id] {
			t.Errorf("legacy action %q should be removed", id)
		}
	}
}
