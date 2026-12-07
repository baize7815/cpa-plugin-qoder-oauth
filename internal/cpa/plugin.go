package cpa

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

const (
	ProviderID     = "qoder"
	Version        = "0.1.1"
	DefaultLogoURL = "https://raw.githubusercontent.com/baize7815/cpa-plugin-qoder-oauth/main/assets/icon.png"
)

type HostCallFunc func(method string, payload []byte) ([]byte, error)

type rpcRegistration struct {
	SchemaVersion uint32             `json:"schema_version"`
	Metadata      pluginapi.Metadata `json:"metadata"`
	Capabilities  rpcCapabilities    `json:"capabilities"`
}

type rpcCapabilities struct {
	ModelProvider         bool                         `json:"model_provider"`
	AuthProvider          bool                         `json:"auth_provider"`
	Executor              bool                         `json:"executor"`
	ExecutorModelScope    pluginapi.ExecutorModelScope `json:"executor_model_scope,omitempty"`
	ExecutorInputFormats  []string                     `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats []string                     `json:"executor_output_formats,omitempty"`
	ManagementAPI         bool                         `json:"management_api"`
	QuotaProvider         bool                         `json:"quota_provider"`
}

type rpcIdentifierResponse struct {
	Identifier          string                        `json:"identifier"`
	Identifiers         []string                      `json:"identifiers,omitempty"`
	CredentialProviders []string                      `json:"credential_providers,omitempty"`
	Entries             []pluginapi.AuthProviderEntry `json:"entries,omitempty"`
}

type Plugin struct {
	mu          sync.RWMutex
	ctx         context.Context
	cancel      context.CancelFunc
	config      PluginConfig
	hostCall    HostCallFunc
	hostAuthDir string
	checkinOnce sync.Once
	checkinWake chan struct{}
}

func NewPlugin(hostCall HostCallFunc) *Plugin {
	ctx, cancel := context.WithCancel(context.Background())
	return &Plugin{
		ctx:         ctx,
		cancel:      cancel,
		config:      DefaultPluginConfig(),
		hostCall:    hostCall,
		checkinWake: make(chan struct{}, 1),
	}
}

func (p *Plugin) SetHostCall(fn HostCallFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hostCall = fn
}

func (p *Plugin) rememberHostAuthDir(dir string) {
	if dir == "" {
		return
	}
	p.mu.Lock()
	p.hostAuthDir = dir
	p.mu.Unlock()
}

func (p *Plugin) getHostAuthDir() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.hostAuthDir
}

func (p *Plugin) callHost(method string, req any) ([]byte, error) {
	p.mu.RLock()
	fn := p.hostCall
	p.mu.RUnlock()
	if fn == nil {
		return nil, fmt.Errorf("hostCall is nil")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	return fn(method, payload)
}

func (p *Plugin) emitStreamChunk(streamID string, payload []byte) error {
	_, err := p.callHost(pluginabi.MethodHostStreamEmit, map[string]any{
		"stream_id": streamID,
		"payload":   payload,
	})
	return err
}

func (p *Plugin) closeStream(streamID string, streamErr error) error {
	req := map[string]any{"stream_id": streamID}
	if streamErr != nil {
		req["error"] = streamErr.Error()
		if pe, ok := streamErr.(*pluginabi.Error); ok && pe != nil {
			req["error_detail"] = pe
		}
	}
	_, err := p.callHost(pluginabi.MethodHostStreamClose, req)
	return err
}

func (p *Plugin) Config() PluginConfig {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.config
}

func (p *Plugin) HandleMethod(method string, raw []byte) (any, error) {
	switch method {
	case pluginabi.MethodPluginRegister, pluginabi.MethodPluginReconfigure:
		return p.handleRegister(raw)
	case pluginabi.MethodPluginQuiesce:
		return map[string]any{"quiesced": true}, nil
	case pluginabi.MethodPluginShutdown:
		p.cancel()
		sweepLogins()
		return map[string]any{"shutdown": true}, nil
	case pluginabi.MethodAuthIdentifier:
		return rpcIdentifierResponse{
			Identifier:          ProviderID,
			Identifiers:         []string{ProviderID},
			CredentialProviders: []string{ProviderID},
			Entries: []pluginapi.AuthProviderEntry{
				{Identifier: ProviderID, Name: "Qoder (CN / Global)", Logo: DefaultLogoURL},
			},
		}, nil
	case pluginabi.MethodAuthParse:
		return p.handleAuthParse(raw)
	case pluginabi.MethodAuthRefresh:
		return p.handleAuthRefresh(raw)
	case pluginabi.MethodAuthLoginStart:
		return p.handleAuthLoginStart(raw)
	case pluginabi.MethodAuthLoginPoll:
		return p.handleAuthLoginPoll(raw)
	case pluginabi.MethodModelStatic:
		return p.handleModelStatic(raw)
	case pluginabi.MethodModelForAuth:
		return p.handleModelForAuth(raw)
	case pluginabi.MethodExecutorIdentifier:
		return rpcIdentifierResponse{Identifier: ProviderID, Identifiers: []string{ProviderID}}, nil
	case pluginabi.MethodExecutorExecute:
		return p.handleExecute(raw)
	case pluginabi.MethodExecutorExecuteStream:
		return p.handleExecuteStream(raw)
	case pluginabi.MethodExecutorCountTokens:
		return map[string]any{"tokens": 0}, nil
	case pluginabi.MethodQuotaIdentifier:
		return p.handleQuotaIdentifier()
	case pluginabi.MethodQuotaDescribe:
		return p.handleQuotaDescribe()
	case pluginabi.MethodQuotaFetch:
		return p.handleQuotaFetch(raw)
	case pluginabi.MethodManagementRegister:
		return p.handleManagementRegister(raw)
	case pluginabi.MethodManagementHandle:
		return p.handleManagementHandle(raw)
	default:
		return nil, fmt.Errorf("unsupported method: %s", method)
	}
}

func (p *Plugin) handleRegister(raw []byte) (any, error) {
	if len(raw) > 0 {
		var in struct {
			ConfigYAML []byte                      `json:"config_yaml"`
			Host       pluginapi.HostConfigSummary `json:"host"`
		}
		if err := json.Unmarshal(raw, &in); err == nil {
			if in.Host.AuthDir != "" {
				p.rememberHostAuthDir(in.Host.AuthDir)
			}
			if len(in.ConfigYAML) > 0 {
				cfg := ParsePluginConfig(in.ConfigYAML)
				p.mu.Lock()
				p.config = cfg
				p.mu.Unlock()
			}
		}
	}
	p.startCheckinScheduler()
	select {
	case p.checkinWake <- struct{}{}:
	default:
	}

	return rpcRegistration{
		SchemaVersion: pluginabi.SchemaVersion,
		Metadata: pluginapi.Metadata{
			Name:             "Qoder OAuth",
			Version:          Version,
			Author:           "baize7815",
			GitHubRepository: "https://github.com/baize7815/cpa-plugin-qoder-oauth",
			Logo:             DefaultLogoURL,
			ConfigFields: []pluginapi.ConfigField{
				{
					Name:        "region",
					Type:        pluginapi.ConfigFieldTypeEnum,
					Default:     "cn",
					EnumValues:  []string{"cn", "global"},
					Description: "默认登录与调用地区：cn（Qoder 中国版 qoder.com.cn）或 global（国际版 qoder.com）",
				},
				{
					Name:        "model_prefix",
					Type:        pluginapi.ConfigFieldTypeString,
					Default:     "qoder",
					Description: "模型名前缀（默认 qoder，生成如 qoder/Qwen3.7-Plus，避免与内置渠道重名）",
				},
				{
					Name:        "checkin_enabled",
					Type:        pluginapi.ConfigFieldTypeBoolean,
					Default:     true,
					Description: "是否启用每日自动签到领积分（默认开启）",
				},
				{
					Name:        "checkin_time",
					Type:        pluginapi.ConfigFieldTypeString,
					Default:     "09:00",
					Description: "每日定时签到时间（HH:MM，默认 09:00；若早于官方 10:00 开窗会自动在 10:05 补签新窗口）",
				},
				{
					Name:        "checkin_timezone",
					Type:        pluginapi.ConfigFieldTypeString,
					Default:     "Asia/Shanghai",
					Description: "签到定时器时区（默认 Asia/Shanghai，即北京时间 UTC+8）",
				},
				{
					Name:        "cosy_version",
					Type:        pluginapi.ConfigFieldTypeString,
					Default:     DefaultCosyVersion,
					Description: "COSY 网关协议客户端版本号（会自动跟随官方 CLI 最新正式版，不低于此基线）",
				},
				{
					Name:        "umid_path",
					Type:        pluginapi.ConfigFieldTypeString,
					Default:     "",
					Description: "可选：自定义官方 runtime-info 组件路径（用于每日签到 UMID 风控头生成）",
				},
				{
					Name:        "umid_auto_download",
					Type:        pluginapi.ConfigFieldTypeBoolean,
					Default:     true,
					Description: "Linux 云端未安装客户端时，是否自动从官方 npm 包提取 runtime-info（带 SHA-512 校验）",
				},
			},
		},
		Capabilities: rpcCapabilities{
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    pluginapi.ExecutorModelScopeOAuth,
			ExecutorInputFormats:  []string{"chat-completions"},
			ExecutorOutputFormats: []string{"chat-completions"},
			QuotaProvider:         true,
			ManagementAPI:         true,
		},
	}, nil
}
