package cpa

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

var httpClient = &http.Client{Timeout: 30 * time.Second}

// credentialFile is the persisted JSON shape stored in CPA's oauth/ directory per Qoder account.
type credentialFile struct {
	Type          string `json:"type"`
	Provider      string `json:"provider"`
	OAuthProvider string `json:"oauth_provider"`
	AuthKind      string `json:"auth_kind"` // "oauth" | "pat" | "token"
	AccountID     string `json:"account_id"`
	Disabled      bool   `json:"disabled"`
	UpdatedAt     string `json:"updated_at"`
	Region        string `json:"region"` // "cn" | "global"

	// Active chat token pair (job token jt-... or device token dt-... when DeviceChat is true)
	Token        string `json:"token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	DeviceChat   bool   `json:"device_chat,omitempty"`

	// Device token pair kept alongside for /api/v2/quota/usage and /sash/api/v1/me/campaigns daily check-in
	DeviceToken        string `json:"device_token,omitempty"`
	DeviceRefreshToken string `json:"device_refresh_token,omitempty"`
	DeviceExpiresAt    string `json:"device_expires_at,omitempty"`

	// Optional Personal Access Token (pt-...) for long-lived re-exchange
	PAT string `json:"pat,omitempty"`

	// Resolved user & isolated per-account device identity
	UID         string `json:"uid"`
	Email       string `json:"email,omitempty"`
	UserName    string `json:"user_name,omitempty"`
	MachineID   string `json:"machine_id"`
	ChatNodeURL string `json:"chat_node_url,omitempty"`

	// Optional per-account UMID override (when exported from another real device)
	UMIDMachineToken string `json:"umid_machine_token,omitempty"`
	UMIDMachineCode  string `json:"umid_machine_code,omitempty"`
	UMIDMachineType  string `json:"umid_machine_type,omitempty"`
	MachineHostname  string `json:"machine_hostname,omitempty"`

	// Display metadata
	Label       string `json:"label"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	KeySource   string `json:"key_source"`
	Note        string `json:"note,omitempty"`

	// Persisted daily check-in telemetry
	LastCheckinDate    string  `json:"last_checkin_date,omitempty"`
	LastCheckinAt      string  `json:"last_checkin_at,omitempty"`
	LastCheckinStatus  string  `json:"last_checkin_status,omitempty"`
	LastCheckinMessage string  `json:"last_checkin_message,omitempty"`
	LastCheckinDelta   float64 `json:"last_checkin_delta,omitempty"`
}

func (c *credentialFile) chatToken() string {
	if t := strings.TrimSpace(c.Token); t != "" {
		return t
	}
	return strings.TrimSpace(c.DeviceToken)
}

func (c *credentialFile) usageToken() string {
	if t := strings.TrimSpace(c.DeviceToken); t != "" {
		return t
	}
	return strings.TrimSpace(c.Token)
}

func (c *credentialFile) effectiveRegion(cfg PluginConfig) string {
	if strings.TrimSpace(c.Region) != "" {
		return NormalizeRegion(c.Region)
	}
	return NormalizeRegion(cfg.Region)
}

func (c *credentialFile) ensureDefaults(cfg PluginConfig) {
	c.Type = ProviderID
	c.Provider = ProviderID
	c.OAuthProvider = ProviderID
	c.Region = c.effectiveRegion(cfg)
	if strings.TrimSpace(c.MachineID) == "" {
		c.MachineID = newUUID()
	}
	if strings.TrimSpace(c.Token) == "" && strings.TrimSpace(c.DeviceToken) != "" {
		c.Token = strings.TrimSpace(c.DeviceToken)
		c.DeviceChat = true
	}
	if strings.TrimSpace(c.RefreshToken) == "" && strings.TrimSpace(c.DeviceRefreshToken) != "" && c.DeviceChat {
		c.RefreshToken = strings.TrimSpace(c.DeviceRefreshToken)
	}
	if strings.HasPrefix(strings.TrimSpace(c.Token), "dt-") && strings.TrimSpace(c.DeviceToken) == "" {
		c.DeviceToken = strings.TrimSpace(c.Token)
		if strings.HasPrefix(strings.TrimSpace(c.RefreshToken), "drt-") {
			c.DeviceRefreshToken = strings.TrimSpace(c.RefreshToken)
		}
		c.DeviceChat = true
	}
	if c.AccountID == "" {
		suffix := shortHash(firstNonEmpty(c.UID, c.Email, c.chatToken(), c.PAT, c.MachineID))
		c.AccountID = ProviderID + "-" + suffix
	}
	regCfg := GetRegionConfig(c.Region)
	label := firstNonEmpty(c.Note, c.DisplayName, c.Label, c.UserName, c.Email, regCfg.Name)
	c.Label = label
	c.DisplayName = label
	if c.Name == "" {
		c.Name = fmt.Sprintf("%s（%s）", regCfg.Name, label)
	}
	if c.AuthKind == "" {
		if c.PAT != "" {
			c.AuthKind = "pat"
		} else {
			c.AuthKind = "oauth"
		}
	}
	if c.KeySource == "" {
		c.KeySource = c.AuthKind
	}
}

type spentRefreshEntry struct {
	doc credentialFile
	at  time.Time
}

var (
	refreshMu      sync.Mutex
	accountLocks   = map[string]*sync.Mutex{}
	spentRefreshes = map[string]spentRefreshEntry{}
)

func lockForAccount(key string) *sync.Mutex {
	refreshMu.Lock()
	defer refreshMu.Unlock()
	m := accountLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		accountLocks[key] = m
	}
	return m
}

func lookupSpentRefresh(rt string) (credentialFile, bool) {
	if rt == "" {
		return credentialFile{}, false
	}
	refreshMu.Lock()
	defer refreshMu.Unlock()
	now := time.Now()
	for k, v := range spentRefreshes {
		if now.Sub(v.at) > time.Hour {
			delete(spentRefreshes, k)
		}
	}
	entry, ok := spentRefreshes[rt]
	return entry.doc, ok
}

func recordSpentRefresh(rt string, doc credentialFile) {
	if rt == "" {
		return
	}
	refreshMu.Lock()
	spentRefreshes[rt] = spentRefreshEntry{doc: doc, at: time.Now()}
	refreshMu.Unlock()
}

type tokenResponse struct {
	Token            string `json:"token"`
	DeviceToken      string `json:"device_token"`
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	UserID           string `json:"user_id"`
	ExpiresAt        any    `json:"expires_at"`
	ExpiresIn        any    `json:"expires_in"`
	RefreshExpiresAt any    `json:"refresh_token_expires_at"`
}

func parseFlexibleExpiry(expiresAt any, expiresIn any, defaultTTL time.Duration) time.Time {
	if s, ok := expiresAt.(string); ok && strings.TrimSpace(s) != "" {
		s = strings.TrimSpace(s)
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return t
		}
		if ms, err := strconv.ParseInt(s, 10, 64); err == nil && ms > 0 {
			if ms > 100_000_000_000 {
				return time.UnixMilli(ms)
			}
			return time.Unix(ms, 0)
		}
	}
	if f, ok := expiresAt.(float64); ok && f > 0 {
		if f > 100_000_000_000 {
			return time.UnixMilli(int64(f))
		}
		return time.Unix(int64(f), 0)
	}
	if f, ok := expiresIn.(float64); ok && f > 0 {
		// Qoder's jobToken/exchange sometimes returns expires_in in milliseconds (e.g. 86400000) or seconds.
		if f >= 86400*100 {
			return time.Now().Add(time.Duration(int64(f)) * time.Millisecond)
		}
		return time.Now().Add(time.Duration(int64(f)) * time.Second)
	}
	return time.Now().Add(defaultTTL)
}

func nextRefreshTime(expiresAtStr string) time.Time {
	if strings.TrimSpace(expiresAtStr) != "" {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(expiresAtStr)); err == nil {
			target := t.Add(-5 * time.Minute)
			if target.After(time.Now().Add(30 * time.Second)) {
				return target
			}
		}
	}
	return time.Now().Add(45 * time.Minute)
}

func unwrapTokenPayload(raw []byte) (tokenResponse, error) {
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	var tr tokenResponse
	if json.Unmarshal(raw, &env) == nil && len(env.Data) > 0 && env.Data[0] == '{' {
		if err := json.Unmarshal(env.Data, &tr); err == nil {
			return tr, nil
		}
	}
	if err := json.Unmarshal(raw, &tr); err != nil {
		return tr, err
	}
	return tr, nil
}

func exchangePATForJobToken(pat string, region string) (token string, refresh string, exp time.Time, err error) {
	reg := GetRegionConfig(region)
	bodyBytes, _ := json.Marshal(map[string]string{"personal_token": strings.TrimSpace(pat)})
	req, err := http.NewRequest(http.MethodPost, reg.OpenAPIBaseURL+"/api/v1/jobToken/exchange", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Qoder")
	req.Header.Set("Cosy-Version", qoderOpenAPICosyVersion)
	req.Header.Set("Cosy-ClientType", qoderClientType)
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", time.Time{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", "", time.Time{}, fmt.Errorf("PAT 换取令牌失败 HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	tr, err := unwrapTokenPayload(raw)
	if err != nil {
		return "", "", time.Time{}, err
	}
	tok := firstNonEmpty(tr.Token, tr.AccessToken)
	if tok == "" {
		return "", "", time.Time{}, errors.New("PAT 换票响应缺少 token")
	}
	return tok, strings.TrimSpace(tr.RefreshToken), parseFlexibleExpiry(tr.ExpiresAt, tr.ExpiresIn, 24*time.Hour), nil
}

func tradeDeviceForJobToken(deviceToken string, region string) (token string, refresh string, exp time.Time, refused bool, err error) {
	reg := GetRegionConfig(region)
	bodyBytes, _ := json.Marshal(map[string]string{"clientId": reg.ClientID})
	req, err := http.NewRequest(http.MethodPost, reg.OpenAPIBaseURL+"/api/v1/me/jobToken", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", "", time.Time{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(deviceToken))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Qoder")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", time.Time{}, false, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK {
		tr, err := unwrapTokenPayload(raw)
		if err != nil {
			return "", "", time.Time{}, false, err
		}
		tok := firstNonEmpty(tr.Token, tr.AccessToken)
		if tok != "" {
			return tok, strings.TrimSpace(tr.RefreshToken), parseFlexibleExpiry(tr.ExpiresAt, tr.ExpiresIn, 24*time.Hour), false, nil
		}
	}
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return "", "", time.Time{}, true, nil
	}
	return "", "", time.Time{}, false, fmt.Errorf("jobToken trade HTTP %d: %s", resp.StatusCode, truncate(string(raw), 180))
}

func fetchQoderUserInfo(bearer string, region string) (uid, name, email string) {
	reg := GetRegionConfig(region)
	req, err := http.NewRequest(http.MethodGet, reg.OpenAPIBaseURL+"/api/v1/userinfo", nil)
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Qoder")
		req.Header.Set("Cosy-Version", qoderOpenAPICosyVersion)
		req.Header.Set("Cosy-ClientType", qoderClientType)
		if resp, errDo := httpClient.Do(req); errDo == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var info struct {
					ID       string `json:"id"`
					UID      string `json:"uid"`
					UserID   string `json:"user_id"`
					Name     string `json:"name"`
					Username string `json:"username"`
					Nickname string `json:"nickname"`
					Email    string `json:"email"`
					Data     struct {
						ID       string `json:"id"`
						UID      string `json:"uid"`
						Name     string `json:"name"`
						Username string `json:"username"`
						Email    string `json:"email"`
					} `json:"data"`
				}
				if json.Unmarshal(raw, &info) == nil {
					uid = firstNonEmpty(info.ID, info.UID, info.UserID, info.Data.ID, info.Data.UID)
					name = firstNonEmpty(info.Name, info.Username, info.Nickname, info.Data.Name, info.Data.Username)
					email = firstNonEmpty(info.Email, info.Data.Email)
				}
			}
		}
	}
	if uid == "" {
		// Fallback: probe /sash/api/v1/me/campaigns top-level uid when userinfo omits id.
		req2, err2 := http.NewRequest(http.MethodGet, reg.OpenAPIBaseURL+"/sash/api/v1/me/campaigns", nil)
		if err2 == nil {
			req2.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearer))
			req2.Header.Set("Cosy-ClientType", qoderSashClientType)
			req2.Header.Set("Accept", "application/json")
			req2.Header.Set("User-Agent", "Qoder")
			if resp2, errDo2 := httpClient.Do(req2); errDo2 == nil {
				raw2, _ := io.ReadAll(io.LimitReader(resp2.Body, 512*1024))
				resp2.Body.Close()
				if resp2.StatusCode == http.StatusOK {
					uid = extractCampaignTopUID(raw2)
				}
			}
		}
	}
	return uid, name, email
}

func postRefreshEndpoint(baseURL, path, refreshToken string) (token, newRefresh string, exp time.Time, status int, err error) {
	jsonBody, _ := json.Marshal(map[string]string{"refresh_token": refreshToken})
	req, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(jsonBody))
	if err != nil {
		return "", "", time.Time{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Qoder")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", time.Time{}, 0, err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	// Qoder's deviceToken/refresh occasionally rejects application/json with 415 or 400 code=415; retry as form.
	if resp.StatusCode == http.StatusUnsupportedMediaType ||
		(resp.StatusCode == http.StatusBadRequest && strings.Contains(strings.ToLower(string(raw)), "unsupportedmediatype")) {
		form := url.Values{}
		form.Set("refresh_token", refreshToken)
		reqForm, errF := http.NewRequest(http.MethodPost, baseURL+path, strings.NewReader(form.Encode()))
		if errF == nil {
			reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			reqForm.Header.Set("Accept", "application/json")
			reqForm.Header.Set("User-Agent", "Qoder")
			if respF, errDo := httpClient.Do(reqForm); errDo == nil {
				raw, _ = io.ReadAll(io.LimitReader(respF.Body, 1<<20))
				resp = respF
				respF.Body.Close()
			}
		}
	}

	if resp.StatusCode != http.StatusOK {
		return "", "", time.Time{}, resp.StatusCode, fmt.Errorf("refresh HTTP %d: %s", resp.StatusCode, truncate(string(raw), 180))
	}
	tr, err := unwrapTokenPayload(raw)
	if err != nil {
		return "", "", time.Time{}, resp.StatusCode, err
	}
	tok := firstNonEmpty(tr.Token, tr.DeviceToken, tr.AccessToken)
	if tok == "" {
		return "", "", time.Time{}, resp.StatusCode, errors.New("refresh response missing token")
	}
	newRT := firstNonEmpty(tr.RefreshToken, refreshToken)
	return tok, newRT, parseFlexibleExpiry(tr.ExpiresAt, tr.ExpiresIn, 24*time.Hour), http.StatusOK, nil
}

// renewAccountCredential performs single-flight rotation of an account's chat or device token and persists it.
func (p *Plugin) renewAccountCredential(doc credentialFile, hostCallbackID string, forUsageOnly bool) (credentialFile, error) {
	cfg := p.Config()
	doc.ensureDefaults(cfg)
	lock := lockForAccount(firstNonEmpty(doc.AccountID, doc.UID, doc.MachineID))
	lock.Lock()
	defer lock.Unlock()

	reg := GetRegionConfig(doc.Region)

	if forUsageOnly && doc.DeviceRefreshToken != "" && !doc.DeviceChat {
		if spent, ok := lookupSpentRefresh(doc.DeviceRefreshToken); ok {
			return spent, nil
		}
		oldRT := doc.DeviceRefreshToken
		tok, newRT, exp, _, err := postRefreshEndpoint(reg.OpenAPIBaseURL, "/api/v1/deviceToken/refresh", oldRT)
		if err != nil {
			return doc, err
		}
		doc.DeviceToken = tok
		doc.DeviceRefreshToken = newRT
		doc.DeviceExpiresAt = exp.UTC().Format(time.RFC3339)
		doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		recordSpentRefresh(oldRT, doc)
		_ = p.persistUpdatedCredential(hostCallbackID, doc)
		return doc, nil
	}

	spentKey := firstNonEmpty(doc.RefreshToken, doc.DeviceRefreshToken)
	if spent, ok := lookupSpentRefresh(spentKey); ok {
		return spent, nil
	}

	// 1. Device-chat session (standard Qoder CN OAuth login)
	if doc.DeviceChat || strings.HasPrefix(doc.RefreshToken, "drt-") || (doc.RefreshToken == "" && doc.DeviceRefreshToken != "") {
		rt := firstNonEmpty(doc.DeviceRefreshToken, doc.RefreshToken)
		if rt != "" {
			tok, newRT, exp, status, err := postRefreshEndpoint(reg.OpenAPIBaseURL, "/api/v1/deviceToken/refresh", rt)
			if err == nil {
				doc.Token = tok
				doc.RefreshToken = newRT
				doc.DeviceToken = tok
				doc.DeviceRefreshToken = newRT
				expStr := exp.UTC().Format(time.RFC3339)
				doc.ExpiresAt = expStr
				doc.DeviceExpiresAt = expStr
				doc.DeviceChat = true
				doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
				recordSpentRefresh(rt, doc)
				_ = p.persistUpdatedCredential(hostCallbackID, doc)
				return doc, nil
			}
			if status != http.StatusUnauthorized && status != http.StatusForbidden && doc.PAT == "" {
				return doc, err
			}
		}
	}

	// 2. Job-token session
	if strings.TrimSpace(doc.RefreshToken) != "" && !strings.HasPrefix(doc.RefreshToken, "drt-") {
		oldRT := doc.RefreshToken
		tok, newRT, exp, status, err := postRefreshEndpoint(reg.OpenAPIBaseURL, "/api/v1/jobToken/refresh", oldRT)
		if err == nil {
			doc.Token = tok
			doc.RefreshToken = newRT
			doc.ExpiresAt = exp.UTC().Format(time.RFC3339)
			doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			recordSpentRefresh(oldRT, doc)
			_ = p.persistUpdatedCredential(hostCallbackID, doc)
			return doc, nil
		}
		if status != http.StatusUnauthorized && status != http.StatusForbidden && doc.DeviceToken == "" && doc.PAT == "" {
			return doc, err
		}
	}

	// 3. Re-trade device token for fresh job token if device token is present
	if doc.DeviceToken != "" {
		if jTok, jRT, jExp, _, err := tradeDeviceForJobToken(doc.DeviceToken, doc.Region); err == nil && jTok != "" {
			doc.Token = jTok
			if jRT != "" {
				doc.RefreshToken = jRT
			}
			doc.ExpiresAt = jExp.UTC().Format(time.RFC3339)
			doc.DeviceChat = false
			doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			recordSpentRefresh(spentKey, doc)
			_ = p.persistUpdatedCredential(hostCallbackID, doc)
			return doc, nil
		}
	}

	// 4. Re-exchange PAT (pt-...) if backed by PAT
	if strings.TrimSpace(doc.PAT) != "" {
		jTok, jRT, jExp, err := exchangePATForJobToken(doc.PAT, doc.Region)
		if err != nil {
			return doc, err
		}
		doc.Token = jTok
		doc.RefreshToken = jRT
		doc.ExpiresAt = jExp.UTC().Format(time.RFC3339)
		doc.DeviceChat = false
		doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		recordSpentRefresh(spentKey, doc)
		_ = p.persistUpdatedCredential(hostCallbackID, doc)
		return doc, nil
	}

	return doc, errors.New("Qoder 登录凭据已过期且无可续期的 refresh_token 或 PAT，请重新扫码/网页授权")
}

func (p *Plugin) resolveOAuthDir() string {
	if cfgDir := strings.TrimSpace(p.Config().AuthDir); cfgDir != "" {
		return cfgDir
	}
	if hostDir := strings.TrimSpace(p.getHostAuthDir()); hostDir != "" {
		return hostDir
	}
	for _, c := range []string{"../oauth", "../../oauth", "oauth", "auths", "../auths"} {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return "../oauth"
}

func (p *Plugin) toAuthData(doc credentialFile) pluginapi.AuthData {
	doc.ensureDefaults(p.Config())
	raw, _ := json.Marshal(doc)
	return pluginapi.AuthData{
		Provider:    ProviderID,
		ID:          doc.AccountID,
		FileName:    doc.AccountID + ".json",
		Label:       doc.DisplayName,
		Disabled:    doc.Disabled,
		StorageJSON: raw,
		Metadata: map[string]any{
			"uid":        doc.UID,
			"email":      doc.Email,
			"region":     doc.Region,
			"machine_id": doc.MachineID,
			"auth_kind":  doc.AuthKind,
		},
		Attributes:       map[string]string{"auth_provider": ProviderID, "region": doc.Region},
		NextRefreshAfter: nextRefreshTime(doc.ExpiresAt),
	}
}

func (p *Plugin) persistUpdatedCredential(hostCallbackID string, doc credentialFile) error {
	auth := p.toAuthData(doc)
	saveReq := map[string]any{
		"name": auth.FileName,
		"json": json.RawMessage(auth.StorageJSON),
	}
	if hostCallbackID != "" {
		saveReq["host_callback_id"] = hostCallbackID
	}
	if respBytes, err := p.callHost(pluginabi.MethodHostAuthSave, saveReq); err == nil {
		var env pluginabi.Envelope
		if json.Unmarshal(respBytes, &env) == nil && env.OK {
			return nil
		}
	}
	dir := p.resolveOAuthDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+auth.FileName+".tmp")
	if err := os.WriteFile(tmp, auth.StorageJSON, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, auth.FileName))
}
