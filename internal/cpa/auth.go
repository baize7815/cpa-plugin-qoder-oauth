package cpa

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

const deviceFlowTTL = 15 * time.Minute

type loginSession struct {
	nonce     string
	verifier  string
	challenge string
	machineID string
	region    string
	loginURL  string
	createdAt time.Time
}

var (
	loginMu sync.Mutex
	logins  = map[string]*loginSession{}
)

func sweepLogins() {
	loginMu.Lock()
	defer loginMu.Unlock()
	now := time.Now()
	for k, v := range logins {
		if now.Sub(v.createdAt) > deviceFlowTTL {
			delete(logins, k)
		}
	}
}

func (p *Plugin) startDeviceLogin(regionOverride string) *loginSession {
	sweepLogins()
	cfg := p.Config()
	region := NormalizeRegion(firstNonEmpty(regionOverride, cfg.Region))
	reg := GetRegionConfig(region)

	verifier, challenge := newPKCE()
	nonce := newUUID()
	// Every account gets its own isolated machine_id so cloud multi-account sessions never collide
	// or kick out the user's local desktop Qoder CN client.
	machineID := newUUID()

	q := url.Values{}
	q.Set("challenge", challenge)
	q.Set("challenge_method", "S256")
	q.Set("machine_id", machineID)
	q.Set("nonce", nonce)
	q.Set("client_id", reg.ClientID)

	st := &loginSession{
		nonce:     nonce,
		verifier:  verifier,
		challenge: challenge,
		machineID: machineID,
		region:    region,
		loginURL:  reg.DeviceLoginURL + "?" + q.Encode(),
		createdAt: time.Now(),
	}
	loginMu.Lock()
	logins[nonce] = st
	loginMu.Unlock()
	return st
}

func (p *Plugin) handleAuthLoginStart(raw []byte) (any, error) {
	var req pluginapi.AuthLoginStartRequest
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
		if req.Host.AuthDir != "" {
			p.rememberHostAuthDir(req.Host.AuthDir)
		}
	}
	st := p.startDeviceLogin("")
	return pluginapi.AuthLoginStartResponse{
		Provider:  ProviderID,
		URL:       st.loginURL,
		State:     st.nonce,
		ExpiresAt: st.createdAt.Add(deviceFlowTTL),
		Metadata: map[string]any{
			"machine_id": st.machineID,
			"region":     st.region,
		},
	}, nil
}

func (p *Plugin) pollDeviceLoginState(nonce string) (pluginapi.AuthLoginPollResponse, *credentialFile) {
	nonce = strings.TrimSpace(nonce)
	loginMu.Lock()
	st := logins[nonce]
	loginMu.Unlock()
	if st == nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "登录会话不存在或已过期，请重新点击添加账号",
		}, nil
	}
	if time.Since(st.createdAt) > deviceFlowTTL {
		loginMu.Lock()
		delete(logins, nonce)
		loginMu.Unlock()
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "登录授权超时（15 分钟），请重新发起",
		}, nil
	}

	reg := GetRegionConfig(st.region)
	q := url.Values{}
	q.Set("nonce", st.nonce)
	q.Set("verifier", st.verifier)
	q.Set("challenge_method", "S256")
	pollURL := reg.OpenAPIBaseURL + "/api/v1/deviceToken/poll?" + q.Encode()

	httpReq, err := http.NewRequest(http.MethodGet, pollURL, nil)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: err.Error(),
		}, nil
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "Qoder")

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "等待浏览器完成授权（网络重试中）",
		}, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusAccepted {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "请在任意本地/手机浏览器打开链接完成 Qoder 扫码或账号登录（无需回填回调地址，云端自动取票）",
		}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: fmt.Sprintf("取票失败 HTTP %d: %s", resp.StatusCode, truncate(string(body), 160)),
		}, nil
	}

	tr, err := unwrapTokenPayload(body)
	if err != nil {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "解析授权结果失败: " + err.Error(),
		}, nil
	}
	devToken := firstNonEmpty(tr.Token, tr.DeviceToken, tr.AccessToken)
	if devToken == "" {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "等待浏览器确认授权…",
		}, nil
	}
	devRefresh := strings.TrimSpace(tr.RefreshToken)
	devExp := parseFlexibleExpiry(tr.ExpiresAt, tr.ExpiresIn, 24*time.Hour)

	uid, name, email := fetchQoderUserInfo(devToken, st.region)
	uid = firstNonEmpty(uid, tr.UserID)

	chatToken := devToken
	chatRefresh := devRefresh
	chatExp := devExp
	deviceChat := true

	if jTok, jRT, jExp, refused, errTrade := tradeDeviceForJobToken(devToken, st.region); errTrade == nil && jTok != "" {
		chatToken = jTok
		if jRT != "" {
			chatRefresh = jRT
		}
		chatExp = jExp
		deviceChat = false
		if uid == "" {
			u2, n2, e2 := fetchQoderUserInfo(jTok, st.region)
			uid = firstNonEmpty(uid, u2)
			name = firstNonEmpty(name, n2)
			email = firstNonEmpty(email, e2)
		}
	} else if !refused && !reg.DeviceChat {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: "换取会话令牌失败: " + fmt.Sprintf("%v", errTrade),
		}, nil
	}

	if uid == "" {
		uid = "qoder-" + shortHash(devToken)
	}
	accountID := ProviderID + "-" + shortHash(st.region+":"+uid)
	displayLabel := firstNonEmpty(name, email, uid)

	doc := credentialFile{
		Type:               ProviderID,
		Provider:           ProviderID,
		OAuthProvider:      ProviderID,
		AuthKind:           "oauth",
		AccountID:          accountID,
		UpdatedAt:          time.Now().UTC().Format(time.RFC3339),
		Region:             st.region,
		Token:              chatToken,
		RefreshToken:       chatRefresh,
		ExpiresAt:          chatExp.UTC().Format(time.RFC3339),
		DeviceChat:         deviceChat,
		DeviceToken:        devToken,
		DeviceRefreshToken: devRefresh,
		DeviceExpiresAt:    devExp.UTC().Format(time.RFC3339),
		UID:                uid,
		Email:              email,
		UserName:           name,
		MachineID:          st.machineID,
		Label:              displayLabel,
		Name:               fmt.Sprintf("%s OAuth（%s）", reg.Name, displayLabel),
		DisplayName:        displayLabel,
		KeySource:          "oauth",
	}
	auth := p.toAuthData(doc)

	loginMu.Lock()
	delete(logins, nonce)
	loginMu.Unlock()

	// Warm up model catalog & remote-agent endpoint cache asynchronously.
	go func(d credentialFile) {
		_, _ = p.fetchAccountModels(d)
		_, _ = p.discoverRegionEndpoints(d)
	}(doc)

	return pluginapi.AuthLoginPollResponse{
		Status:  pluginapi.AuthLoginStatusSuccess,
		Message: "登录成功：" + displayLabel,
		Auth:    auth,
	}, &doc
}

func (p *Plugin) handleAuthLoginPoll(raw []byte) (any, error) {
	var req pluginapi.AuthLoginPollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.login.poll: %w", err)
	}
	resp, _ := p.pollDeviceLoginState(req.State)
	return resp, nil
}

func (p *Plugin) handleAuthParse(raw []byte) (any, error) {
	var req pluginapi.AuthParseRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.parse: %w", err)
	}
	if req.Host.AuthDir != "" {
		p.rememberHostAuthDir(req.Host.AuthDir)
	}
	if len(req.RawJSON) == 0 {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	var doc credentialFile
	if err := json.Unmarshal(req.RawJSON, &doc); err != nil {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	fileName := strings.TrimSpace(req.FileName)
	if !strings.EqualFold(doc.Type, ProviderID) &&
		!strings.EqualFold(doc.Provider, ProviderID) &&
		!strings.HasPrefix(strings.ToLower(fileName), ProviderID+"-") {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	doc.ensureDefaults(p.Config())
	auth := p.toAuthData(doc)
	if fileName != "" && strings.HasSuffix(strings.ToLower(fileName), ".json") {
		auth.FileName = fileName
	}
	// Preserve original raw bytes if already well-formed so host fields aren't needlessly rewritten.
	auth.StorageJSON = req.RawJSON
	return pluginapi.AuthParseResponse{Handled: true, Auth: auth}, nil
}

func (p *Plugin) handleAuthRefresh(raw []byte) (any, error) {
	var req pluginapi.AuthRefreshRequest
	var snakeReq struct {
		AuthID      string `json:"auth_id"`
		StorageJSON []byte `json:"storage_json"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode auth.refresh: %w", err)
	}
	if len(req.StorageJSON) == 0 {
		_ = json.Unmarshal(raw, &snakeReq)
		if len(snakeReq.StorageJSON) > 0 {
			req.StorageJSON = snakeReq.StorageJSON
		}
		if req.AuthID == "" {
			req.AuthID = snakeReq.AuthID
		}
	}
	if req.Host.AuthDir != "" {
		p.rememberHostAuthDir(req.Host.AuthDir)
	}
	var doc credentialFile
	if len(req.StorageJSON) == 0 || json.Unmarshal(req.StorageJSON, &doc) != nil {
		return nil, errors.New("无法解析待刷新的 Qoder 凭据文件")
	}
	updated, err := p.renewAccountCredential(doc, "", false)
	if err != nil {
		return nil, err
	}
	auth := p.toAuthData(updated)
	if req.AuthID != "" {
		auth.ID = req.AuthID
	}
	return pluginapi.AuthRefreshResponse{Auth: auth, NextRefreshAfter: auth.NextRefreshAfter}, nil
}

// buildCredentialFromImport accepts a JSON credentialFile, a Personal Access Token (pt-...),
// or a Qoder-Daily token line ("dt-...|drt-..." or "备注|dt-...|drt-...").
func (p *Plugin) buildCredentialFromImport(rawText, regionOverride, note string) (credentialFile, error) {
	text := strings.TrimSpace(rawText)
	if text == "" {
		return credentialFile{}, errors.New("导入内容不能为空")
	}
	cfg := p.Config()
	region := NormalizeRegion(firstNonEmpty(regionOverride, cfg.Region))
	reg := GetRegionConfig(region)

	// Case 1: JSON object
	if strings.HasPrefix(text, "{") {
		var doc credentialFile
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return credentialFile{}, fmt.Errorf("解析 JSON 凭据失败: %w", err)
		}
		if regionOverride != "" && doc.Region == "" {
			doc.Region = region
		}
		if note != "" && doc.Note == "" {
			doc.Note = note
		}
		doc.ensureDefaults(cfg)
		if doc.chatToken() == "" && doc.PAT != "" {
			tok, rt, exp, err := exchangePATForJobToken(doc.PAT, doc.Region)
			if err != nil {
				return credentialFile{}, err
			}
			doc.Token = tok
			doc.RefreshToken = rt
			doc.ExpiresAt = exp.UTC().Format(time.RFC3339)
		}
		if doc.chatToken() == "" {
			return credentialFile{}, errors.New("JSON 凭据缺少 token 或 pat 字段")
		}
		if doc.UID == "" {
			uid, name, email := fetchQoderUserInfo(doc.chatToken(), doc.Region)
			doc.UID = firstNonEmpty(uid, "qoder-"+shortHash(doc.chatToken()))
			doc.UserName = firstNonEmpty(doc.UserName, name)
			doc.Email = firstNonEmpty(doc.Email, email)
		}
		doc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		doc.ensureDefaults(cfg)
		return doc, nil
	}

	// Case 2: Personal Access Token (pt-...)
	if strings.HasPrefix(text, "pt-") && !strings.Contains(text, "|") {
		jTok, jRT, jExp, err := exchangePATForJobToken(text, region)
		if err != nil {
			return credentialFile{}, err
		}
		uid, name, email := fetchQoderUserInfo(jTok, region)
		uid = firstNonEmpty(uid, "pat-"+shortHash(text))
		label := firstNonEmpty(note, name, email, uid)
		doc := credentialFile{
			AuthKind:     "pat",
			Region:       region,
			Token:        jTok,
			RefreshToken: jRT,
			ExpiresAt:    jExp.UTC().Format(time.RFC3339),
			DeviceChat:   false,
			PAT:          text,
			UID:          uid,
			Email:        email,
			UserName:     name,
			MachineID:    newUUID(),
			AccountID:    ProviderID + "-" + shortHash(region+":"+uid),
			Label:        label,
			DisplayName:  label,
			Name:         fmt.Sprintf("%s PAT（%s）", reg.Name, label),
			Note:         note,
			KeySource:    "pat",
			UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
		}
		doc.ensureDefaults(cfg)
		return doc, nil
	}

	// Case 3: Pipe-separated token ("dt-...|drt-..." or "备注|dt-...|drt-...")
	parts := strings.Split(text, "|")
	var access, refresh, parsedNote string
	switch len(parts) {
	case 1:
		access = strings.TrimSpace(parts[0])
	case 2:
		access = strings.TrimSpace(parts[0])
		refresh = strings.TrimSpace(parts[1])
	default:
		if strings.HasPrefix(strings.TrimSpace(parts[0]), "dt-") || strings.HasPrefix(strings.TrimSpace(parts[0]), "jt-") {
			access = strings.TrimSpace(parts[0])
			refresh = strings.TrimSpace(parts[1])
		} else {
			parsedNote = strings.TrimSpace(parts[0])
			access = strings.TrimSpace(parts[1])
			refresh = strings.TrimSpace(parts[2])
		}
	}
	if access == "" && refresh == "" {
		return credentialFile{}, errors.New("未识别到有效的 PAT (pt-...) 或 Token (dt-...|drt-...)")
	}
	isDevice := strings.HasPrefix(access, "dt-") || strings.HasPrefix(refresh, "drt-") || access == ""
	doc := credentialFile{
		AuthKind:    "token",
		Region:      region,
		Token:       access,
		RefreshToken: refresh,
		DeviceChat:  isDevice,
		MachineID:   newUUID(),
		Note:        firstNonEmpty(note, parsedNote),
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	if isDevice {
		doc.DeviceToken = access
		doc.DeviceRefreshToken = refresh
	}
	uid, name, email := fetchQoderUserInfo(access, region)
	if uid == "" && refresh != "" {
		if renewed, errR := p.renewAccountCredential(doc, "", false); errR == nil {
			doc = renewed
			uid, name, email = fetchQoderUserInfo(doc.chatToken(), region)
		}
	}
	doc.UID = firstNonEmpty(uid, "tok-"+shortHash(firstNonEmpty(access, refresh)))
	doc.UserName = name
	doc.Email = email
	doc.AccountID = ProviderID + "-" + shortHash(region+":"+doc.UID)
	doc.ensureDefaults(cfg)
	return doc, nil
}
