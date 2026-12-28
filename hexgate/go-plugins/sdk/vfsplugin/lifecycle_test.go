package vfsplugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type stubLifecyclePlugin struct{}

func (stubLifecyclePlugin) Manifest() Manifest {
	return Manifest{
		ID:          "stub-private",
		Category:    CategorySource,
		DisplayName: "Stub Private Plugin",
		Version:     "0.1.0",
		APIVersion:  APIVersion,
	}
}

func (stubLifecyclePlugin) BuildInstance(_ context.Context, _ InstanceConfig) (Instance, error) {
	return nil, NewError(ErrCodeUnsupported, "not implemented")
}

func TestHasValidMagicEnvAcceptsBothHexgateAndLux(t *testing.T) {
	t.Setenv(PluginMagicEnv, "")
	t.Setenv(LuxPluginMagicEnv, "")
	if hasValidMagicEnv() {
		t.Fatalf("expected false when neither magic env is set")
	}

	t.Setenv(PluginMagicEnv, PluginMagicValue)
	if !hasValidMagicEnv() {
		t.Fatalf("expected true when %s is set", PluginMagicEnv)
	}

	t.Setenv(PluginMagicEnv, "")
	t.Setenv(LuxPluginMagicEnv, LuxPluginMagicValue)
	if !hasValidMagicEnv() {
		t.Fatalf("expected true when %s is set", LuxPluginMagicEnv)
	}
}

func TestHealthAndUnifiedLifecycleEndpoints(t *testing.T) {
	srv := NewServer(stubLifecyclePlugin{})

	// GET /v1/health reports protocol = lux-uds.v1 alongside api_version = vfs.v1
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", rec.Code)
	}
	var health HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health.Status != "ok" || health.Protocol != LuxUDSProtocol || health.APIVersion != APIVersion {
		t.Fatalf("unexpected health response: %+v", health)
	}

	// POST /v1/lifecycle/hello
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/lifecycle/hello", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("hello status = %d, want 200", rec.Code)
	}
	var hello struct {
		Result struct {
			ID       string `json:"id"`
			Protocol string `json:"protocol"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hello); err != nil {
		t.Fatalf("decode hello: %v", err)
	}
	if hello.Result.ID != "stub-private" || hello.Result.Protocol != LuxUDSProtocol {
		t.Fatalf("unexpected hello result: %+v", hello.Result)
	}

	// POST /v1/lifecycle/shutdown triggers shutdown hook
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.SetShutdownHook(cancel)

	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/lifecycle/shutdown", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("shutdown status = %d, want 200", rec.Code)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("expected shutdown hook to cancel context")
	}
}
