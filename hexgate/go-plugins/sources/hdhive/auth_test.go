package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildOAuthCallbackURL(t *testing.T) {
	got, err := buildOAuthCallbackURL("", "http://192.168.10.50:2084/", "sess123")
	if err != nil {
		t.Fatalf("buildOAuthCallbackURL origin error: %v", err)
	}
	if got != "http://192.168.10.50:2084/api/plugins/hdhive/oauth/callback/sess123" {
		t.Fatalf("unexpected callback url: %q", got)
	}

	got2, err := buildOAuthCallbackURL("https://hg.example.com/api/plugins/hdhive/oauth/callback", "", "sess456")
	if err != nil {
		t.Fatalf("buildOAuthCallbackURL custom base error: %v", err)
	}
	if got2 != "https://hg.example.com/api/plugins/hdhive/oauth/callback/sess456" {
		t.Fatalf("unexpected custom callback url: %q", got2)
	}

	got3, err := buildOAuthCallbackURL("https://external.example.com/my-cb", "", "sess789")
	if err != nil {
		t.Fatalf("buildOAuthCallbackURL external error: %v", err)
	}
	if got3 != "https://external.example.com/my-cb" {
		t.Fatalf("unexpected external callback url: %q", got3)
	}
}

func TestHdhiveOAuthAuthFlowAndCallback(t *testing.T) {
	const testSecret = "test-oauth-flow-secret"
	var gotCallback string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/session":
			var body struct {
				ClientNonce string `json:"client_nonce"`
				ClientProof string `json:"client_proof"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			serverNonce := "srv-nonce-oauth"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"session_id":   "psess-oauth",
					"server_nonce": serverNonce,
					"server_proof": symediaProof(testSecret, "server", serverNonce),
					"expires_in":   3600,
				},
			})
		case "/api/v1/oauth/start":
			gotCallback = r.URL.Query().Get("callback")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":       true,
				"authorize_url": "https://re0.me/openapi/authorize?state=st-oauth-1",
				"state":         "st-oauth-1",
			})
		case "/api/v1/open/31321/me":
			if r.Header.Get("X-Proxy-User-Key") != "key-oauth-xyz" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id":       31321,
					"username": "tg1466183538",
					"nickname": "皮蛋 小鸭",
					"points":   1049,
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := &HdhivePlugin{}
	m := p.Manifest()
	if len(m.AuthFlows) != 1 || m.AuthFlows[0].ID != hdhiveOAuthFlowID || m.AuthFlows[0].Kind != "oauth" {
		t.Fatalf("unexpected auth flows: %+v", m.AuthFlows)
	}

	startResp, err := p.StartAuthFlow(context.Background(), hdhiveOAuthFlowID, map[string]any{
		"symedia_proxy_base_url": srv.URL,
		"symedia_proxy_secret":   testSecret,
		"callback_origin":        "http://192.168.10.50:2084",
		"instance_id":            "hdhive-main",
	})
	if err != nil {
		t.Fatalf("StartAuthFlow error: %v", err)
	}
	if startResp.SessionID == "" || startResp.AuthURL != "https://re0.me/openapi/authorize?state=st-oauth-1" {
		t.Fatalf("unexpected startResp: %+v", startResp)
	}
	wantCB := "http://192.168.10.50:2084/api/plugins/hdhive/oauth/callback/" + startResp.SessionID
	if gotCallback != wantCB {
		t.Fatalf("callback sent to proxy = %q, want %q", gotCallback, wantCB)
	}

	poll1, err := p.PollAuthFlow(context.Background(), hdhiveOAuthFlowID, startResp.SessionID)
	if err != nil || poll1.Status != "pending" {
		t.Fatalf("expected pending before callback, got %+v err=%v", poll1, err)
	}

	// Simulate manual fallback paste or automatic callback delivery
	cbResp, err := p.ExecutePluginAction(context.Background(), "complete_oauth_callback", map[string]any{
		"session_id":   startResp.SessionID,
		"callback_url": wantCB + "?userid=31321&proxy_user_key=key-oauth-xyz&refresh_expires_at=2027-01-19T00%3A27%3A42Z",
	})
	if err != nil {
		t.Fatalf("complete_oauth_callback error: %v", err)
	}
	if !cbResp.OK || cbResp.Data["symedia_proxy_userid"] != "31321" || cbResp.Data["symedia_proxy_user_key"] != "key-oauth-xyz" {
		t.Fatalf("unexpected callback resp: %+v", cbResp)
	}
	if cbResp.Data["nickname"] != "皮蛋 小鸭" || cbResp.Data["points"] != 1049 || cbResp.Data["instance_id"] != "hdhive-main" {
		t.Fatalf("missing enriched me data: %+v", cbResp.Data)
	}

	poll2, err := p.PollAuthFlow(context.Background(), hdhiveOAuthFlowID, startResp.SessionID)
	if err != nil || poll2.Status != "completed" {
		t.Fatalf("expected completed after callback, got %+v err=%v", poll2, err)
	}
	if poll2.Result["symedia_proxy_userid"] != "31321" || !strings.Contains(toStr(poll2.Result["account"]), "皮蛋 小鸭") {
		t.Fatalf("unexpected poll result: %+v", poll2.Result)
	}

	// Unknown session should fail
	if _, err := p.ExecutePluginAction(context.Background(), "complete_oauth_callback", map[string]any{
		"session_id":     "non-existent-session",
		"userid":         "31321",
		"proxy_user_key": "key-oauth-xyz",
	}); err == nil {
		t.Fatal("expected error for unknown session_id")
	}
}

func TestMultiChannelOAuthFlows(t *testing.T) {
	// 1) NextEmby: 0 HTTP start + direct access_token callback (no code/state required)
	nSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/open/me" && r.Header.Get("Authorization") == "Bearer n-tok-1" {
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":101,"username":"n_user","points":88}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer nSrv.Close()

	p := &HdhivePlugin{}
	nStart, err := p.StartAuthFlow(context.Background(), hdhiveOAuthFlowID, map[string]any{
		"channel":          "nextemby",
		"channel_base_url": nSrv.URL,
		"callback_origin":  "http://localhost:2084",
		"instance_id":      "hd-n",
	})
	if err != nil {
		t.Fatalf("NextEmby StartAuthFlow: %v", err)
	}
	if !strings.Contains(nStart.AuthURL, "/login?target_url=") || !strings.Contains(nStart.AuthURL, nStart.SessionID) {
		t.Fatalf("unexpected NextEmby AuthURL: %q", nStart.AuthURL)
	}
	nCB, err := p.ExecutePluginAction(context.Background(), "complete_oauth_callback", map[string]any{
		"session_id":    nStart.SessionID,
		"access_token":  "n-tok-1",
		"refresh_token": "n-ref-1",
	})
	if err != nil || !nCB.OK || nCB.Data["points"] != 88 {
		t.Fatalf("NextEmby callback failed: %+v err=%v", nCB, err)
	}
	pe, _ := nCB.Data["persist_extra"].(map[string]any)
	if pe["channel"] != "nextemby" || pe["channel_access_token"] != "n-tok-1" {
		t.Fatalf("unexpected NextEmby persist_extra: %+v", pe)
	}

	// 2) EmbyPulse: /hdhive/oauth/init + exact relay redirect_uri on /hdhive/oauth/token
	var gotTokenRedirect string
	pSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hdhive/oauth/init":
			_, _ = w.Write([]byte(`{"success":true,"data":{"relay_state":"pulse-st-99","redirect_uri":"https://relay.example.test/hdhive/callback"}}`))
		case "/hdhive/oauth/token":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotTokenRedirect = body["redirect_uri"]
			if body["grant_type"] != "authorization_code" || body["code"] != "pulse-code-1" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"access_token":"p-tok-1","refresh_token":"p-ref-1","expires_in":3600}}`))
		case "/hdhive/api/me":
			if r.Header.Get("Authorization") != "Bearer p-tok-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":202,"username":"p_user","points":256}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer pSrv.Close()

	pStart, err := p.StartAuthFlow(context.Background(), hdhiveOAuthFlowID, map[string]any{
		"channel":          "embypulse",
		"channel_base_url": pSrv.URL,
		"callback_origin":  "http://localhost:2084",
		"instance_id":      "hd-p",
	})
	if err != nil {
		t.Fatalf("EmbyPulse StartAuthFlow: %v", err)
	}
	if !strings.Contains(pStart.AuthURL, "state=pulse-st-99") {
		t.Fatalf("unexpected EmbyPulse AuthURL: %q", pStart.AuthURL)
	}
	// Query-based callback matched by state (no session_id param!)
	pCB, err := p.ExecutePluginAction(context.Background(), "complete_oauth_callback", map[string]any{
		"state": "pulse-st-99",
		"code":  "pulse-code-1",
	})
	if err != nil || !pCB.OK || pCB.Data["points"] != 256 {
		t.Fatalf("EmbyPulse callback failed: %+v err=%v", pCB, err)
	}
	if gotTokenRedirect != "https://relay.example.test/hdhive/callback" {
		t.Fatalf("EmbyPulse token exchange must send relay redirect_uri, got %q", gotTokenRedirect)
	}

	// 3) TGTO123: 0 HTTP start + active polling (/api/token/status + /api/me)
	var tgtoAuthorized bool
	tSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/token/status":
			if !tgtoAuthorized {
				_, _ = w.Write([]byte(`{"success":true,"has_access_token":false,"auth_required":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":true,"has_access_token":true,"auth_required":false}`))
		case "/api/me":
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":303,"username":"t_user","points":500}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer tSrv.Close()

	tStart, err := p.StartAuthFlow(context.Background(), hdhiveOAuthFlowID, map[string]any{
		"channel":          "tgto123",
		"channel_base_url": tSrv.URL,
		"instance_id":      "hd-t",
	})
	if err != nil {
		t.Fatalf("TGTO123 StartAuthFlow: %v", err)
	}
	if tStart.Result["external_relay_oauth"] != true {
		t.Fatalf("expected external_relay_oauth=true for tgto123, got %+v", tStart.Result)
	}
	tPoll1, err := p.PollAuthFlow(context.Background(), hdhiveOAuthFlowID, tStart.SessionID)
	if err != nil || tPoll1.Status != "pending" {
		t.Fatalf("expected pending before authorization, got %+v err=%v", tPoll1, err)
	}
	// 重置上次轮询时间以便测试立刻触发第二次轮询
	p.oauthMu.Lock()
	p.oauthSessions[tStart.SessionID].lastPollAt = p.oauthSessions[tStart.SessionID].lastPollAt.Add(-5 * 1e9)
	p.oauthMu.Unlock()
	tgtoAuthorized = true
	tPoll2, err := p.PollAuthFlow(context.Background(), hdhiveOAuthFlowID, tStart.SessionID)
	if err != nil || tPoll2.Status != "completed" || tPoll2.Result["points"] != 500 {
		t.Fatalf("expected completed after TGTO123 poll, got %+v err=%v", tPoll2, err)
	}

	// 4) EmbyToolkit: /api/etk/register + /api/etk/authorize-url + active poll
	eSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/etk/register":
			_, _ = w.Write([]byte(`{"success":true,"data":{"instance_id":"etk-id-1","instance_secret":"etk-sec-1"}}`))
		case "/api/etk/authorize-url":
			_, _ = w.Write([]byte(`{"success":true,"data":{"authorize_url":"https://re0.me/etk/auth"}}`))
		case "/api/hdhive/status":
			// 测试经典怪癖：authorized=false 但 has_access_token=true 必须判定为已授权！
			_, _ = w.Write([]byte(`{"success":true,"authorized":false,"has_access_token":true}`))
		case "/api/hdhive/me":
			_, _ = w.Write([]byte(`{"success":true,"data":{"id":404,"username":"e_user","points":66}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer eSrv.Close()

	eStart, err := p.StartAuthFlow(context.Background(), hdhiveOAuthFlowID, map[string]any{
		"channel":          "embytoolkit",
		"channel_base_url": eSrv.URL,
	})
	if err != nil || eStart.AuthURL != "https://re0.me/etk/auth" {
		t.Fatalf("EmbyToolkit StartAuthFlow failed: %+v err=%v", eStart, err)
	}
	ePoll, err := p.PollAuthFlow(context.Background(), hdhiveOAuthFlowID, eStart.SessionID)
	if err != nil || ePoll.Status != "completed" || ePoll.Result["points"] != 66 {
		t.Fatalf("EmbyToolkit poll failed: %+v err=%v", ePoll, err)
	}
}
