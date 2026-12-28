package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

const (
	defaultSymediaProxyBaseURL = "https://hdhive.symedia.top"
	// Symedia 客户端内置的 HDHive OpenProxy 共享密钥（可在插件配置中覆盖）。
	defaultSymediaProxySecret = "qXo2bETzfGpJlIBiEkRLGqnB3oY1Sb9NiHrALR5_ggdlnr8409MbApGVZbKrAr3X"
	symediaSessionRefreshSkew = 30 * time.Second
)

// symediaProxyClient 保持向后兼容的类型别名，底层统一由七渠道客户端 re0Client 驱动。
type symediaProxyClient = re0Client

func newSymediaProxyClient(baseURL, secret, proxyUserID, proxyUserKey, userAgent string, httpClient *http.Client, store *stateStore, minGap time.Duration) *symediaProxyClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultSymediaProxyBaseURL
	}
	if strings.TrimSpace(secret) == "" {
		secret = defaultSymediaProxySecret
	}
	creds := ChannelCredentials{
		Channel:       string(channelSymedia),
		SymediaUserID: strings.TrimSpace(proxyUserID),
		ProxyUserKey:  strings.TrimSpace(proxyUserKey),
		ProxySecret:   strings.TrimSpace(secret),
	}
	return newRE0Client(re0ClientOptions{
		Mode:        channelSymedia,
		BaseURL:     baseURL,
		SiteBaseURL: defaultBaseURL,
		Secret:      secret,
		UserAgent:   userAgent,
		Creds:       creds,
		HTTPClient:  httpClient,
		Store:       store,
		MinGap:      minGap,
	})
}

func symediaProof(secret, label, nonce string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("hdhive-openproxy-proof\n" + label + "\n" + nonce))
	return hex.EncodeToString(mac.Sum(nil))
}

// symediaHKDFSHA256 复刻 HDHive OpenProxy 的 HKDF-SHA256（extract + expand）。
func symediaHKDFSHA256(ikm, salt, info []byte, length int) []byte {
	prkMAC := hmac.New(sha256.New, salt)
	prkMAC.Write(ikm)
	prk := prkMAC.Sum(nil)

	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	if len(out) > length {
		out = out[:length]
	}
	return out
}

func symediaTokenURLSafe(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func isSymediaProxyAuthFailure(raw []byte) bool {
	return symediaLooksLikeProxyAuthError(raw)
}
