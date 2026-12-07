package cpa

import (
	"os"
	"path/filepath"
	"strings"
)

const (
	RegionCN     = "cn"
	RegionGlobal = "global"

	DefaultClientID    = "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb"
	DefaultCosyVersion = "1.1.96"
)

type RegionEndpointsConfig struct {
	Region         string
	Name           string
	ClientID       string
	GatewayBaseURL string
	OpenAPIBaseURL string
	CenterBaseURL  string
	DeviceLoginURL string
	ManageURL      string
	PATManageURL   string
	DeviceChat     bool
}

func GetRegionConfig(region string) RegionEndpointsConfig {
	switch NormalizeRegion(region) {
	case RegionGlobal:
		return RegionEndpointsConfig{
			Region:         RegionGlobal,
			Name:           "Qoder Global",
			ClientID:       DefaultClientID,
			GatewayBaseURL: "https://api3.qoder.sh",
			OpenAPIBaseURL: "https://openapi.qoder.sh",
			CenterBaseURL:  "https://center.qoder.sh",
			DeviceLoginURL: "https://qoder.com/device/selectAccounts",
			ManageURL:      "https://qoder.com",
			PATManageURL:   "https://qoder.com/account/integrations",
			DeviceChat:     false,
		}
	default:
		return RegionEndpointsConfig{
			Region:         RegionCN,
			Name:           "Qoder CN",
			ClientID:       DefaultClientID,
			GatewayBaseURL: "https://gateway.qoder.com.cn",
			OpenAPIBaseURL: "https://openapi.qoder.com.cn",
			CenterBaseURL:  "https://gateway.qoder.com.cn",
			DeviceLoginURL: "https://qoder.cn/device/selectAccounts",
			ManageURL:      "https://qoder.com.cn",
			PATManageURL:   "https://qoder.com.cn/account/integrations",
			DeviceChat:     true,
		}
	}
}

func NormalizeRegion(region string) string {
	switch strings.ToLower(strings.TrimSpace(region)) {
	case "global", "intl", "international", "us":
		return RegionGlobal
	default:
		return RegionCN
	}
}

type PluginConfig struct {
	Region           string
	ModelPrefix      string
	CosyVersion      string
	PublicBaseURL    string
	AuthDir          string
	CheckinEnabled   bool
	CheckinTime      string
	CheckinTimezone  string
	UMIDPath         string
	UMIDAutoDownload bool
}

func DefaultQoderDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".qoder-cn")
	}
	return ".qoder-cn"
}

func DefaultPluginConfig() PluginConfig {
	return PluginConfig{
		Region:           RegionCN,
		ModelPrefix:      "qoder",
		CosyVersion:      DefaultCosyVersion,
		PublicBaseURL:    "http://127.0.0.1:8317",
		AuthDir:          "",
		CheckinEnabled:   true,
		CheckinTime:      "09:00",
		CheckinTimezone:  "Asia/Shanghai",
		UMIDPath:         "",
		UMIDAutoDownload: true,
	}
}

func ParsePluginConfig(raw []byte) PluginConfig {
	cfg := DefaultPluginConfig()
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if idx := strings.Index(v, " #"); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "region":
			if v != "" {
				cfg.Region = NormalizeRegion(v)
			}
		case "model_prefix":
			cfg.ModelPrefix = strings.Trim(v, "/")
		case "cosy_version", "client_version":
			if v != "" {
				cfg.CosyVersion = v
			}
		case "public_base_url":
			if v != "" {
				cfg.PublicBaseURL = strings.TrimRight(v, "/")
			}
		case "auth_dir":
			if v != "" {
				cfg.AuthDir = v
			}
		case "checkin_enabled":
			cfg.CheckinEnabled = parseBoolDefault(v, true)
		case "checkin_time":
			if isValidHHMM(v) {
				cfg.CheckinTime = v
			}
		case "checkin_timezone":
			if v != "" {
				cfg.CheckinTimezone = v
			}
		case "umid_path":
			if v != "" {
				cfg.UMIDPath = v
			}
		case "umid_auto_download":
			cfg.UMIDAutoDownload = parseBoolDefault(v, true)
		}
	}
	return cfg
}

func parseBoolDefault(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return def
	}
}

func isValidHHMM(v string) bool {
	parts := strings.Split(strings.TrimSpace(v), ":")
	if len(parts) != 2 {
		return false
	}
	h := parseDigits(parts[0])
	m := parseDigits(parts[1])
	return h >= 0 && h <= 23 && m >= 0 && m <= 59
}

func parseDigits(s string) int {
	if len(s) == 0 || len(s) > 2 {
		return -1
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return -1
		}
		n = n*10 + int(s[i]-'0')
	}
	return n
}
