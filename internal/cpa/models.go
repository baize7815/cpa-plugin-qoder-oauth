package cpa

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

const (
	maxOutputTokens      = 131072
	defaultContextWindow = 1000000
	modelCacheTTL        = 30 * time.Minute
	endpointCacheTTL     = 60 * time.Minute
)

type qoderModelCatalogEntry struct {
	Key            string `json:"key"`
	Enable         bool   `json:"enable"`
	DisplayName    string `json:"display_name"`
	MaxInputTokens int64  `json:"max_input_tokens,omitempty"`
	ContextConfig  map[string]struct {
		TokenCount int64 `json:"token_count"`
		IsDefault  bool  `json:"is_default"`
	} `json:"context_config,omitempty"`
	IsVL           bool `json:"is_vl"`
	IsReasoning    bool `json:"is_reasoning"`
	ThinkingConfig *struct {
		Disabled any `json:"disabled,omitempty"`
		Enabled  *struct {
			Efforts   map[string]map[string]any `json:"efforts,omitempty"`
			IsDefault bool                      `json:"is_default,omitempty"`
		} `json:"enabled,omitempty"`
	} `json:"thinking_config,omitempty"`
	Source string `json:"source,omitempty"`
}

type resolvedModelSpec struct {
	PublicID       string
	DisplayName    string
	UpstreamKey    string
	Source         string
	ContextLength  int64
	Vision         bool
	Reasoning      bool
	SupportsEffort bool
	AllowsDisable  bool
	RawEntry       map[string]any
}

var seedModelsCN = []resolvedModelSpec{
	{PublicID: "Auto", DisplayName: "Auto", UpstreamKey: "auto", Source: "system", ContextLength: 200000, Vision: true, Reasoning: true, AllowsDisable: true},
	{PublicID: "Qwen3.7-Max", DisplayName: "Qwen3.7-Max", UpstreamKey: "qmodel_latest", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, AllowsDisable: true},
	{PublicID: "Qwen3.7-Plus", DisplayName: "Qwen3.7-Plus", UpstreamKey: "qmodel", Source: "system", ContextLength: defaultContextWindow, Vision: false, Reasoning: true, AllowsDisable: true},
	{PublicID: "Qwen3.6-Flash", DisplayName: "Qwen3.6-Flash", UpstreamKey: "q36fmodel", Source: "system", ContextLength: defaultContextWindow, Vision: false, Reasoning: true, AllowsDisable: true},
	{PublicID: "DeepSeek-V4-Pro", DisplayName: "DeepSeek-V4-Pro", UpstreamKey: "dmodel", Source: "system", ContextLength: defaultContextWindow, Vision: false, Reasoning: true, AllowsDisable: true},
	{PublicID: "DeepSeek-V4-Flash", DisplayName: "DeepSeek-V4-Flash", UpstreamKey: "dfmodel", Source: "system", ContextLength: defaultContextWindow, Vision: false, Reasoning: false, AllowsDisable: true},
	{PublicID: "GLM-5.2", DisplayName: "GLM-5.2", UpstreamKey: "gm51model", Source: "system", ContextLength: 200000, Vision: true, Reasoning: true, AllowsDisable: true},
	{PublicID: "Kimi-K2.7-Code", DisplayName: "Kimi-K2.7-Code", UpstreamKey: "kmodel", Source: "system", ContextLength: 256000, Vision: true, Reasoning: true, AllowsDisable: true},
	{PublicID: "MiniMax-M2.7", DisplayName: "MiniMax-M2.7", UpstreamKey: "mmodel", Source: "system", ContextLength: 200000, Vision: false, Reasoning: false, AllowsDisable: true},
}

var seedModelsGlobal = []resolvedModelSpec{
	{PublicID: "Auto", DisplayName: "Auto", UpstreamKey: "auto", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, AllowsDisable: true},
	{PublicID: "Ultimate", DisplayName: "Ultimate", UpstreamKey: "ultimate", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "Fast", DisplayName: "Fast", UpstreamKey: "fast", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: false, AllowsDisable: true},
	{PublicID: "Efficient", DisplayName: "Efficient", UpstreamKey: "efficient", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: false, AllowsDisable: true},
	{PublicID: "Sonus", DisplayName: "Sonus", UpstreamKey: "smodel", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: false},
	{PublicID: "Qwen4-Max", DisplayName: "Qwen4-Max", UpstreamKey: "qmodel_latest", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "Qwen3.8-Max", DisplayName: "Qwen3.8-Max", UpstreamKey: "qmodel_38max", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "Qwen3.8-Flash", DisplayName: "Qwen3.8-Flash", UpstreamKey: "qfmodel", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "Kimi-K3.1-Pro", DisplayName: "Kimi-K3.1-Pro", UpstreamKey: "kmodel_latest", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: false, AllowsDisable: true},
	{PublicID: "GLM-5.4", DisplayName: "GLM-5.4", UpstreamKey: "gmodel_latest", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "DeepSeek-V4-Pro", DisplayName: "DeepSeek-V4-Pro", UpstreamKey: "dmodel", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "DeepSeek-Flash", DisplayName: "DeepSeek-Flash", UpstreamKey: "dfmodel", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: true, SupportsEffort: true, AllowsDisable: true},
	{PublicID: "MiniMax-M3.1-Flash", DisplayName: "MiniMax-M3.1-Flash", UpstreamKey: "mmodel", Source: "system", ContextLength: defaultContextWindow, Vision: true, Reasoning: false, AllowsDisable: true},
}

type cachedCatalog struct {
	specs     []resolvedModelSpec
	updatedAt time.Time
}

type regionEndpointSet struct {
	RemoteAgentNodes []string
	InferNodes       []string
	SecurityNodes    []string
	UpdatedAt        time.Time
}

var (
	catalogMu     sync.RWMutex
	catalogCache  = map[string]cachedCatalog{}
	endpointMu    sync.RWMutex
	endpointCache = map[string]regionEndpointSet{}
)

func toPublicModelID(displayName string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(displayName) {
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "QoderModel"
	}
	return b.String()
}

func seedSpecsForRegion(region string) []resolvedModelSpec {
	if NormalizeRegion(region) == RegionGlobal {
		return seedModelsGlobal
	}
	return seedModelsCN
}

func specsToModelInfos(specs []resolvedModelSpec, prefix string) []pluginapi.ModelInfo {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	out := make([]pluginapi.ModelInfo, 0, len(specs))
	seen := map[string]bool{}
	for _, s := range specs {
		id := s.PublicID
		if prefix != "" {
			id = prefix + "/" + s.PublicID
		}
		low := strings.ToLower(id)
		if seen[low] {
			continue
		}
		seen[low] = true
		mods := []string{"text"}
		if s.Vision {
			mods = append(mods, "image")
		}
		ctx := s.ContextLength
		if ctx <= 0 {
			ctx = defaultContextWindow
		}
		var thinking *pluginapi.ThinkingSupport
		if s.Reasoning {
			thinking = &pluginapi.ThinkingSupport{
				ZeroAllowed:    s.AllowsDisable,
				DynamicAllowed: true,
				Levels:         []string{"low", "medium", "high"},
			}
		}
		out = append(out, pluginapi.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    ProviderID,
			Type:                       "chat",
			DisplayName:                s.DisplayName,
			Name:                       s.PublicID,
			Description:                "Qoder (" + s.UpstreamKey + ")",
			InputTokenLimit:            ctx,
			OutputTokenLimit:           maxOutputTokens,
			ContextLength:              ctx,
			MaxCompletionTokens:        maxOutputTokens,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "max_tokens", "stream", "tools", "tool_choice", "reasoning_effort"},
			SupportedInputModalities:   mods,
			SupportedOutputModalities:  []string{"text"},
			Thinking:                   thinking,
		})
	}
	return out
}

func (p *Plugin) handleModelStatic(_ []byte) (any, error) {
	// Every Qoder model requires an authenticated OAuth/PAT account; keep StaticModels empty
	// under ExecutorModelScopeOAuth so CPA only registers models actually served by active accounts.
	return pluginapi.ModelResponse{Provider: ProviderID}, nil
}

func (p *Plugin) handleModelForAuth(raw []byte) (any, error) {
	cfg := p.Config()
	var req pluginapi.AuthModelRequest
	var altReq struct {
		StorageJSON []byte             `json:"storage_json"`
		Auth        pluginapi.AuthData `json:"auth"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
		if req.Host.AuthDir != "" {
			p.rememberHostAuthDir(req.Host.AuthDir)
		}
		if len(req.StorageJSON) == 0 {
			_ = json.Unmarshal(raw, &altReq)
			if len(altReq.StorageJSON) > 0 {
				req.StorageJSON = altReq.StorageJSON
			} else if len(altReq.Auth.StorageJSON) > 0 {
				req.StorageJSON = altReq.Auth.StorageJSON
			}
		}
	}
	var doc credentialFile
	if len(req.StorageJSON) > 0 && json.Unmarshal(req.StorageJSON, &doc) == nil {
		doc.ensureDefaults(cfg)
		if specs, err := p.getOrFetchAccountModels(doc); err == nil && len(specs) > 0 {
			return pluginapi.ModelResponse{
				Provider: ProviderID,
				Models:   specsToModelInfos(specs, cfg.ModelPrefix),
			}, nil
		}
		return pluginapi.ModelResponse{
			Provider: ProviderID,
			Models:   specsToModelInfos(seedSpecsForRegion(doc.Region), cfg.ModelPrefix),
		}, nil
	}
	return pluginapi.ModelResponse{
		Provider: ProviderID,
		Models:   specsToModelInfos(seedSpecsForRegion(cfg.Region), cfg.ModelPrefix),
	}, nil
}

func (p *Plugin) getOrFetchAccountModels(doc credentialFile) ([]resolvedModelSpec, error) {
	key := doc.Region + ":" + firstNonEmpty(doc.AccountID, doc.UID)
	catalogMu.RLock()
	cached, ok := catalogCache[key]
	catalogMu.RUnlock()
	if ok && time.Since(cached.updatedAt) < modelCacheTTL && len(cached.specs) > 0 {
		return cached.specs, nil
	}
	specs, err := p.fetchAccountModels(doc)
	if err != nil {
		if len(cached.specs) > 0 {
			return cached.specs, nil
		}
		return nil, err
	}
	return specs, nil
}

func (p *Plugin) fetchAccountModels(doc credentialFile) ([]resolvedModelSpec, error) {
	cfg := p.Config()
	doc.ensureDefaults(cfg)
	token := doc.chatToken()
	if token == "" || doc.UID == "" {
		return seedSpecsForRegion(doc.Region), nil
	}
	reg := GetRegionConfig(doc.Region)
	listURL := strings.TrimRight(reg.GatewayBaseURL, "/") + "/algo/api/v2/model/list?Encode=1"
	headers, err := BuildCosyHeaders(nil, listURL, CosyCredentials{
		UserID:    doc.UID,
		AuthToken: token,
		Name:      doc.UserName,
		Email:     doc.Email,
		MachineID: doc.MachineID,
	}, cfg.CosyVersion)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, listURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return seedSpecsForRegion(doc.Region), nil
	}
	rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var parsed struct {
		Chat []json.RawMessage `json:"chat"`
	}
	if json.Unmarshal(rawBody, &parsed) != nil || len(parsed.Chat) == 0 {
		if decoded, errD := QoderDecodeBody(rawBody); errD == nil {
			_ = json.Unmarshal(decoded, &parsed)
		}
	}
	if len(parsed.Chat) == 0 {
		return seedSpecsForRegion(doc.Region), nil
	}

	specs := make([]resolvedModelSpec, 0, len(parsed.Chat))
	for _, rawItem := range parsed.Chat {
		var entry qoderModelCatalogEntry
		if json.Unmarshal(rawItem, &entry) != nil {
			continue
		}
		if entry.Key == "" || entry.DisplayName == "" || (!entry.Enable && entry.Key == "auto") {
			continue
		}
		var rawMap map[string]any
		_ = json.Unmarshal(rawItem, &rawMap)

		maxCtx := int64(0)
		for _, cc := range entry.ContextConfig {
			if cc.TokenCount > maxCtx {
				maxCtx = cc.TokenCount
			}
		}
		if maxCtx <= 0 {
			maxCtx = defaultContextWindow
		}
		supportsEffort := entry.ThinkingConfig != nil && entry.ThinkingConfig.Enabled != nil && len(entry.ThinkingConfig.Enabled.Efforts) > 0
		allowsDisable := true
		if supportsEffort && entry.ThinkingConfig.Disabled == nil {
			allowsDisable = false
		}
		specs = append(specs, resolvedModelSpec{
			PublicID:       toPublicModelID(entry.DisplayName),
			DisplayName:    entry.DisplayName,
			UpstreamKey:    entry.Key,
			Source:         firstNonEmpty(entry.Source, "system"),
			ContextLength:  maxCtx,
			Vision:         entry.IsVL,
			Reasoning:      entry.IsReasoning || entry.ThinkingConfig != nil,
			SupportsEffort: supportsEffort,
			AllowsDisable:  allowsDisable,
			RawEntry:       rawMap,
		})
	}
	if len(specs) == 0 {
		return seedSpecsForRegion(doc.Region), nil
	}
	cacheKey := doc.Region + ":" + firstNonEmpty(doc.AccountID, doc.UID)
	catalogMu.Lock()
	catalogCache[cacheKey] = cachedCatalog{specs: specs, updatedAt: time.Now()}
	catalogMu.Unlock()
	return specs, nil
}

func cleanRequestedModelName(model string, prefix string) string {
	m := strings.TrimSpace(model)
	p := strings.Trim(strings.TrimSpace(prefix), "/")
	if p != "" && len(m) > len(p)+1 && strings.EqualFold(m[:len(p)+1], p+"/") {
		return m[len(p)+1:]
	}
	if idx := strings.IndexByte(m, '/'); idx > 0 && strings.EqualFold(m[:idx], ProviderID) {
		return m[idx+1:]
	}
	return m
}

func (p *Plugin) resolveModelSpec(requestedModel string, doc credentialFile) resolvedModelSpec {
	cfg := p.Config()
	clean := cleanRequestedModelName(requestedModel, cfg.ModelPrefix)
	cleanCompact := strings.ToLower(toPublicModelID(clean))

	candidates, _ := p.getOrFetchAccountModels(doc)
	allLists := [][]resolvedModelSpec{candidates, seedModelsCN, seedModelsGlobal}
	for _, list := range allLists {
		for _, s := range list {
			if strings.EqualFold(s.PublicID, clean) ||
				strings.ToLower(toPublicModelID(s.DisplayName)) == cleanCompact ||
				strings.EqualFold(s.UpstreamKey, clean) {
				if s.RawEntry == nil {
					s.RawEntry = map[string]any{
						"key":          s.UpstreamKey,
						"is_reasoning": s.Reasoning,
						"source":       firstNonEmpty(s.Source, "system"),
					}
				}
				return s
			}
		}
	}
	// Pass through unknown model key directly so newly added upstream keys still work without plugin rebuild.
	return resolvedModelSpec{
		PublicID:      clean,
		DisplayName:   clean,
		UpstreamKey:   clean,
		Source:        "system",
		ContextLength: defaultContextWindow,
		Reasoning:     true,
		AllowsDisable: true,
		RawEntry: map[string]any{
			"key":          clean,
			"is_reasoning": true,
			"source":       "system",
		},
	}
}

func normalizeNodeURL(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if !strings.HasPrefix(t, "http://") && !strings.HasPrefix(t, "https://") {
		t = "https://" + t
	}
	return strings.TrimRight(t, "/")
}

func (p *Plugin) discoverRegionEndpoints(doc credentialFile) (regionEndpointSet, error) {
	cfg := p.Config()
	doc.ensureDefaults(cfg)
	key := doc.Region + ":" + firstNonEmpty(doc.AccountID, doc.UID)
	endpointMu.RLock()
	cached, ok := endpointCache[key]
	endpointMu.RUnlock()
	if ok && time.Since(cached.UpdatedAt) < endpointCacheTTL {
		return cached, nil
	}

	token := doc.chatToken()
	if token == "" || doc.UID == "" {
		return regionEndpointSet{}, nil
	}
	reg := GetRegionConfig(doc.Region)
	epURL := strings.TrimRight(reg.CenterBaseURL, "/") + "/algo/api/v3/service/region/endpoints"
	headers, err := BuildCosyHeaders(nil, epURL, CosyCredentials{
		UserID:    doc.UID,
		AuthToken: token,
		Name:      doc.UserName,
		Email:     doc.Email,
		MachineID: doc.MachineID,
	}, cfg.CosyVersion)
	if err != nil {
		return cached, err
	}
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, epURL, nil)
	if err != nil {
		return cached, err
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return cached, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return cached, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var payload struct {
		InferNodes  []string            `json:"inferNodes"`
		Security    []string            `json:"security"`
		DataNodeMap map[string][]string `json:"dataNodeMap"`
	}
	if json.Unmarshal(raw, &payload) != nil || (len(payload.InferNodes) == 0 && len(payload.DataNodeMap) == 0) {
		if dec, errD := QoderDecodeBody(raw); errD == nil {
			_ = json.Unmarshal(dec, &payload)
		}
	}
	var set regionEndpointSet
	for _, u := range payload.DataNodeMap["remote_agent"] {
		if n := normalizeNodeURL(u); n != "" {
			set.RemoteAgentNodes = append(set.RemoteAgentNodes, n)
		}
	}
	for _, u := range payload.InferNodes {
		if n := normalizeNodeURL(u); n != "" {
			set.InferNodes = append(set.InferNodes, n)
		}
	}
	for _, u := range payload.Security {
		if n := normalizeNodeURL(u); n != "" {
			set.SecurityNodes = append(set.SecurityNodes, n)
		}
	}
	if len(set.RemoteAgentNodes) > 0 || len(set.InferNodes) > 0 || len(set.SecurityNodes) > 0 {
		set.UpdatedAt = time.Now()
		endpointMu.Lock()
		endpointCache[key] = set
		endpointMu.Unlock()
	}
	return set, nil
}

func (p *Plugin) chatNodeCandidates(doc credentialFile) []string {
	reg := GetRegionConfig(doc.Region)
	set, _ := p.discoverRegionEndpoints(doc)
	seen := map[string]bool{}
	var out []string
	push := func(u string) {
		n := normalizeNodeURL(u)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if doc.ChatNodeURL != "" {
		push(doc.ChatNodeURL)
	}
	for _, u := range set.RemoteAgentNodes {
		push(u)
	}
	push(reg.GatewayBaseURL)
	for _, u := range set.InferNodes {
		push(u)
	}
	for _, u := range set.SecurityNodes {
		push(u)
	}
	return out
}
