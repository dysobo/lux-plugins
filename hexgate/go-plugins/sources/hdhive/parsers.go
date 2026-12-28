package main

import (
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"math"
	neturl "net/url"
	"regexp"
	"strconv"
	"strings"
)

const maxOfflineURLBytes = 4096

var reSizeFull = regexp.MustCompile(`(?i)^\s*(\d+(?:\.\d+)?)\s*([A-Za-z]*)\s*$`)

// parseSizeBytes 按官方 D1 规范精确解析体积文本：
// - 无单位纯数字：(0, 10000] 视为 GB（×1e9）；纯整数 >= 1 MiB (1048576) 视为字节；其余 (10000, 1048576) 返回 0（fail-closed）
// - 带十进制单位：B/KB/MB/GB/TB（1000 进制）
// - 带二进制单位：KiB/MiB/GiB/TiB（1024 进制）
func parseSizeBytes(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0
	}
	m := reSizeFull.FindStringSubmatch(s)
	if len(m) < 3 {
		return 0
	}
	numPart := m[1]
	unit := strings.ToLower(m[2])
	amount, err := strconv.ParseFloat(numPart, 64)
	if err != nil || amount < 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
		return 0
	}
	if unit == "" {
		if amount > 0 && amount <= 10000.0 {
			return int64(math.Round(amount * 1e9))
		}
		if !strings.Contains(numPart, ".") && amount >= 1048576.0 {
			if n, pErr := strconv.ParseInt(numPart, 10, 64); pErr == nil && n > 0 {
				return n
			}
		}
		return 0
	}
	var scale float64
	switch unit {
	case "b", "bytes", "byte":
		scale = 1.0
	case "k", "kb":
		scale = 1e3
	case "m", "mb":
		scale = 1e6
	case "g", "gb":
		scale = 1e9
	case "t", "tb":
		scale = 1e12
	case "ki", "kib":
		scale = 1024.0
	case "mi", "mib":
		scale = 1048576.0
	case "gi", "gib":
		scale = 1073741824.0
	case "ti", "tib":
		scale = 1099511627776.0
	default:
		return 0
	}
	return int64(math.Round(amount * scale))
}

var allowed115Hosts = map[string]bool{
	"115.com":        true,
	"www.115.com":    true,
	"115cdn.com":     true,
	"www.115cdn.com": true,
	"anxia.com":      true,
	"www.anxia.com":  true,
	"115vod.com":     true,
	"www.115vod.com": true,
}

func isASCIIAlnum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// parse115ShareURL 解析并白名单校验 115 分享链接，返回 (shareCode, receiveCode, ok)。
func parse115ShareURL(raw string) (shareCode, pwd string, ok bool) {
	s := strings.Trim(strings.TrimSpace(raw), "\"'`<>")
	u, err := neturl.Parse(s)
	if err != nil || u == nil {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.User != nil {
		return "", "", false
	}
	host := strings.ToLower(u.Hostname())
	if !allowed115Hosts[host] {
		return "", "", false
	}
	if !strings.HasPrefix(u.Path, "/s/") {
		return "", "", false
	}
	code := strings.TrimRight(strings.TrimPrefix(u.Path, "/s/"), "/")
	if !isASCIIAlnum(code) {
		return "", "", false
	}
	pickPwd := func(qs string) string {
		if qs == "" {
			return ""
		}
		vals, pErr := neturl.ParseQuery(qs)
		if pErr != nil {
			return ""
		}
		lowerMap := make(map[string]string, len(vals))
		for k, vs := range vals {
			if len(vs) > 0 && strings.TrimSpace(vs[0]) != "" {
				lowerMap[strings.ToLower(k)] = strings.TrimSpace(vs[0])
			}
		}
		for _, k := range []string{"password", "pwd", "receive_code"} {
			if v := lowerMap[k]; v != "" {
				return v
			}
		}
		return ""
	}
	pwd = pickPwd(u.RawQuery)
	if pwd == "" && u.Fragment != "" {
		if strings.Contains(u.Fragment, "=") {
			pwd = pickPwd(u.Fragment)
		} else {
			cand, uErr := neturl.QueryUnescape(u.Fragment)
			if uErr != nil {
				cand = u.Fragment
			}
			cand = strings.TrimSpace(cand)
			if len(cand) >= 1 && len(cand) <= 16 && isASCIIAlnum(cand) {
				pwd = cand
			}
		}
	}
	return code, pwd, true
}

// normalizeED2K 校验并规范化 ED2K 链接为 ed2k://|file|<clean>|<size>|<32lowerhex>[|<extras>]|/。
func normalizeED2K(raw string) (string, bool) {
	s := strings.Trim(strings.TrimSpace(raw), "\"'`<>")
	if len(s) == 0 || len(s) > maxOfflineURLBytes || !strings.HasPrefix(strings.ToLower(s), "ed2k://|") {
		return "", false
	}
	rest := s[len("ed2k://"):]
	parts := strings.Split(rest, "|")
	if len(parts) < 5 || parts[0] != "" || !strings.EqualFold(parts[1], "file") {
		return "", false
	}
	name, err := neturl.PathUnescape(parts[2])
	if err != nil {
		name = parts[2]
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "", false
	}
	name = strings.NewReplacer("/", "_", "\\", "_", "|", "_").Replace(name)

	sizeStr := strings.TrimSpace(parts[3])
	sizeVal, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || sizeVal <= 0 {
		return "", false
	}

	rawHash := strings.TrimSpace(parts[4])
	if len(parts) == 5 {
		rawHash, _, _ = strings.Cut(rawHash, "?")
		rawHash = strings.TrimSpace(strings.TrimRight(rawHash, "/"))
	}
	if len(rawHash) != 32 || !isHexString(rawHash) {
		return "", false
	}

	var extras []string
	for _, seg := range parts[5:] {
		cleaned, _, _ := strings.Cut(seg, "?")
		cleaned = strings.TrimRight(strings.TrimSpace(cleaned), "/")
		if cleaned != "" && cleaned != "/" {
			extras = append(extras, cleaned)
		}
	}
	var tail strings.Builder
	for _, e := range extras {
		tail.WriteByte('|')
		tail.WriteString(e)
	}
	return fmt.Sprintf("ed2k://|file|%s|%s|%s%s|/", name, sizeStr, strings.ToLower(rawHash), tail.String()), true
}

// validateMagnet 校验磁力链接格式及唯一有效 BTIH（40 位 hex 或 32 位 base32）。
func validateMagnet(raw string) bool {
	s := strings.Trim(strings.TrimSpace(raw), "\"'`<>")
	if len(s) == 0 || len(s) > maxOfflineURLBytes || !strings.HasPrefix(strings.ToLower(s), "magnet:?") {
		return false
	}
	query, _, _ := strings.Cut(s[len("magnet:?"):], "#")
	hashes := make(map[string]struct{})
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		k, v, hasEq := strings.Cut(pair, "=")
		if !hasEq {
			return false
		}
		kLower := strings.ToLower(k)
		isXT := kLower == "xt"
		if !isXT && strings.HasPrefix(kLower, "xt.") && len(kLower) > 3 {
			allDigits := true
			for i := 3; i < len(kLower); i++ {
				if kLower[i] < '0' || kLower[i] > '9' {
					allDigits = false
					break
				}
			}
			isXT = allDigits
		}
		if !isXT {
			continue
		}
		dec, err := neturl.QueryUnescape(v)
		if err != nil {
			dec = v
		}
		if !strings.HasPrefix(strings.ToLower(dec), "urn:btih:") {
			continue
		}
		btih := dec[len("urn:btih:"):]
		switch len(btih) {
		case 40:
			if !isHexString(btih) {
				return false
			}
			hashes[strings.ToLower(btih)] = struct{}{}
		case 32:
			decoded, bErr := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(btih))
			if bErr != nil || len(decoded) != 20 {
				return false
			}
			hashes[hex.EncodeToString(decoded)] = struct{}{}
		default:
			return false
		}
	}
	return len(hashes) == 1
}

var (
	reInlineURL    = regexp.MustCompile(`https?://[^\s"'<>]+`)
	reInlineED2K   = regexp.MustCompile(`(?i)ed2k://\|file\|[^\s"'<>]+`)
	reInlineMagnet = regexp.MustCompile(`(?i)magnet:\?[^\s"'<>]+`)
)

// extractLinkFromText 尝试从一段原始文本中提取有效的分享/磁力/ED2K 链接，并尽可能规范化。
func extractLinkFromText(raw, accessCode string) (linkURL, outCode, fullURL string, ok bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", accessCode, "", false
	}
	code := strings.TrimSpace(accessCode)

	if norm, valid := normalizeED2K(s); valid {
		return norm, "", norm, true
	}
	if validateMagnet(s) {
		clean := strings.Trim(s, "\"'`<>")
		return clean, "", clean, true
	}
	if _, pwd, valid := parse115ShareURL(s); valid {
		clean := strings.Trim(s, "\"'`<>")
		if code == "" {
			code = pwd
		}
		return clean, code, composeFullURL(clean, code, "115"), true
	}
	if u, err := neturl.Parse(strings.Trim(s, "\"'`<>")); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		clean := strings.Trim(s, "\"'`<>")
		return clean, code, composeFullURL(clean, code, ""), true
	}

	if m := reInlineED2K.FindString(s); m != "" {
		if norm, valid := normalizeED2K(m); valid {
			return norm, "", norm, true
		}
	}
	if m := reInlineMagnet.FindString(s); m != "" && validateMagnet(m) {
		return m, "", m, true
	}
	for _, m := range reInlineURL.FindAllString(s, 4) {
		clean := strings.TrimRight(m, ".,;)]}>\"'")
		if _, pwd, valid := parse115ShareURL(clean); valid {
			if code == "" {
				code = pwd
			}
			return clean, code, composeFullURL(clean, code, "115"), true
		}
		if u, err := neturl.Parse(clean); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return clean, code, composeFullURL(clean, code, ""), true
		}
	}
	return "", code, "", false
}
