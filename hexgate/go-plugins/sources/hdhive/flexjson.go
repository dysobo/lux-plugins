package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

// flexInt / flexInt64 兼容 JSON 数字、数字字符串、空串与 null。
type flexInt int

func (f *flexInt) UnmarshalJSON(data []byte) error {
	*f = flexInt(parseFlexInt64(data))
	return nil
}

type flexInt64 int64

func (f *flexInt64) UnmarshalJSON(data []byte) error {
	*f = flexInt64(parseFlexInt64(data))
	return nil
}

func parseFlexInt64(data []byte) int64 {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0
	}
	var n int64
	if err := json.Unmarshal(trimmed, &n); err == nil {
		return n
	}
	var fl float64
	if err := json.Unmarshal(trimmed, &fl); err == nil {
		return int64(fl)
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return 0
		}
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return int64(fv)
		}
	}
	return 0
}
