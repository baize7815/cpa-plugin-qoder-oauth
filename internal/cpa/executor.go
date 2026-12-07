package cpa

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

var (
	streamHTTPClient = &http.Client{}
	validToolIDRe    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	dsmlTagRe        = regexp.MustCompile(`</?(?:[｜|]{0,2}\s*DSML\s*[｜|]{0,2}[^>]*|(?:invoke|invocation|parameter|function_call|function_calls)\b[^>]*)>`)
)

type rpcExecutorRequest struct {
	pluginapi.ExecutorRequest
	StreamID       string `json:"stream_id,omitempty"`
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type rpcExecutorStreamResponse struct {
	Headers http.Header `json:"headers,omitempty"`
}

type sseOuterEnvelope struct {
	StatusCodeValue int    `json:"statusCodeValue"`
	StatusCode      string `json:"statusCode"`
	Body            string `json:"body"`
}

type openedQoderStream struct {
	firstPayloads [][]byte
	doneAlready   bool
	reader        *bufio.Reader
	closer        io.Closer
}

func makeToolIDMapper() func(string) string {
	cache := map[string]string{}
	return func(raw string) string {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return "call_" + shortHash(newUUID())
		}
		if validToolIDRe.MatchString(raw) {
			return raw
		}
		if mapped, ok := cache[raw]; ok {
			return mapped
		}
		var b strings.Builder
		for i := 0; i < len(raw) && b.Len() < 48; i++ {
			c := raw[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
				b.WriteByte(c)
			} else {
				b.WriteByte('_')
			}
		}
		prefix := strings.Trim(b.String(), "_")
		if prefix == "" {
			prefix = "call"
		}
		mapped := prefix + "_" + shortHash(raw)
		if len(mapped) > 64 {
			mapped = mapped[:64]
		}
		cache[raw] = mapped
		return mapped
	}
}

func extractMessageContent(raw any) (normalized any, plainText string) {
	switch v := raw.(type) {
	case string:
		return v, v
	case []any:
		var textBuf strings.Builder
		var parts []map[string]any
		hasImage := false
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			typ, _ := m["type"].(string)
			switch typ {
			case "text", "input_text", "output_text":
				txt, _ := m["text"].(string)
				textBuf.WriteString(txt)
				parts = append(parts, map[string]any{"type": "text", "text": txt})
			case "image_url":
				if iu, ok := m["image_url"].(map[string]any); ok {
					if u, _ := iu["url"].(string); u != "" {
						hasImage = true
						parts = append(parts, map[string]any{
							"type":      "image_url",
							"image_url": map[string]any{"url": u},
						})
					}
				}
			}
		}
		if hasImage {
			return parts, textBuf.String()
		}
		return textBuf.String(), textBuf.String()
	default:
		return "", ""
	}
}

func cleanThinkingArtifacts(s string) string {
	if s == "" {
		return ""
	}
	for _, tag := range []string{"<thinking>", "</thinking>", "<think>", "</think>", "<reasoning>", "</reasoning>", "<thought>", "</thought>"} {
		s = strings.ReplaceAll(s, tag, "")
	}
	return dsmlTagRe.ReplaceAllString(s, "")
}

func buildQoderChatPayload(openAIPayload []byte, spec resolvedModelSpec, doc credentialFile, cosyVer string) (map[string]any, error) {
	var in map[string]any
	if err := json.Unmarshal(openAIPayload, &in); err != nil {
		return nil, pluginabi.NewError("invalid_request", "invalid JSON request payload: "+err.Error(), http.StatusBadRequest)
	}

	mapID := makeToolIDMapper()
	rawMsgs, _ := in["messages"].([]any)
	var sysParts []string
	var qoderMsgs []map[string]any
	lastUserText := ""

	for _, item := range rawMsgs {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		role = strings.ToLower(strings.TrimSpace(role))
		normContent, txt := extractMessageContent(m["content"])

		switch role {
		case "system", "developer":
			if strings.TrimSpace(txt) != "" {
				sysParts = append(sysParts, txt)
			}
		case "user":
			if strings.TrimSpace(txt) != "" {
				lastUserText = txt
			}
			qoderMsgs = append(qoderMsgs, map[string]any{
				"role":    "user",
				"content": normContent,
			})
		case "assistant":
			reasoning, _ := m["reasoning_content"].(string)
			reasoning = cleanThinkingArtifacts(reasoning)
			var mappedTools []map[string]any
			if tcs, ok := m["tool_calls"].([]any); ok {
				for _, rawTC := range tcs {
					tcMap, ok := rawTC.(map[string]any)
					if !ok {
						continue
					}
					fnMap, _ := tcMap["function"].(map[string]any)
					if fnMap == nil {
						continue
					}
					fnName, _ := fnMap["name"].(string)
					var argsStr string
					switch a := fnMap["arguments"].(type) {
					case string:
						argsStr = a
					default:
						b, _ := json.Marshal(a)
						argsStr = string(b)
					}
					idStr, _ := tcMap["id"].(string)
					mappedTools = append(mappedTools, map[string]any{
						"id":   mapID(idStr),
						"type": "function",
						"function": map[string]any{
							"name":      fnName,
							"arguments": argsStr,
						},
					})
				}
			}
			var outContent any = txt
			if txt == "" {
				if len(mappedTools) > 0 || reasoning != "" {
					// Qoder drops assistant messages with null/empty content, orphaning following tool results.
					outContent = " "
				} else {
					outContent = ""
				}
			}
			am := map[string]any{
				"role":    "assistant",
				"content": outContent,
			}
			if reasoning != "" {
				am["reasoning_content"] = reasoning
			}
			if len(mappedTools) > 0 {
				am["tool_calls"] = mappedTools
			}
			qoderMsgs = append(qoderMsgs, am)
		case "tool":
			tcID, _ := m["tool_call_id"].(string)
			qoderMsgs = append(qoderMsgs, map[string]any{
				"role":         "tool",
				"tool_call_id": mapID(tcID),
				"content":      txt,
			})
		}
	}

	if len(sysParts) > 0 {
		sysMsg := map[string]any{
			"role":    "system",
			"content": strings.Join(sysParts, "\n\n"),
		}
		qoderMsgs = append([]map[string]any{sysMsg}, qoderMsgs...)
	}

	var toolsOut []any
	if rawTools, ok := in["tools"].([]any); ok && len(rawTools) > 0 {
		for _, t := range rawTools {
			if tm, ok := t.(map[string]any); ok {
				toolsOut = append(toolsOut, tm)
			}
		}
	}
	if toolsOut == nil {
		toolsOut = []any{}
	}

	maxTok := int64(maxOutputTokens)
	for _, k := range []string{"max_completion_tokens", "max_tokens"} {
		if f, ok := in[k].(float64); ok && int64(f) > 0 && int64(f) < maxTok {
			maxTok = int64(f)
			break
		}
	}

	ctxLen := spec.ContextLength
	if ctxLen <= 0 {
		ctxLen = defaultContextWindow
	}

	// Determine thinking / reasoning_effort configuration
	reqEffort, _ := in["reasoning_effort"].(string)
	reqEffort = strings.ToLower(strings.TrimSpace(reqEffort))
	explicitOff := reqEffort == "none" || reqEffort == "off"
	if th, ok := in["thinking"].(map[string]any); ok {
		if tt, _ := th["type"].(string); strings.EqualFold(tt, "disabled") {
			explicitOff = true
		} else if strings.EqualFold(tt, "enabled") && reqEffort == "" {
			reqEffort = "medium"
		}
	}
	if eb, ok := in["enable_thinking"].(bool); ok {
		if !eb {
			explicitOff = true
		} else if reqEffort == "" {
			reqEffort = "medium"
		}
	}

	enableThinking := spec.Reasoning && !explicitOff
	params := map[string]any{
		"max_tokens":      maxTok,
		"context_length":  ctxLen,
		"enable_thinking": enableThinking,
	}
	if enableThinking {
		if spec.SupportsEffort && reqEffort != "" && reqEffort != "none" && reqEffort != "off" {
			params["reasoning_effort"] = reqEffort
		}
	} else if spec.AllowsDisable {
		params["reasoning_effort"] = "none"
	}

	modelCfg := map[string]any{}
	for k, v := range spec.RawEntry {
		modelCfg[k] = v
	}
	modelCfg["key"] = spec.UpstreamKey
	modelCfg["is_reasoning"] = enableThinking

	recordID := newUUID()
	userSeed, _ := in["user"].(string)
	sessionPart := stableHash("qoder-cpa", doc.UID, spec.UpstreamKey)
	sessionID := sessionPart + "-" + firstNonEmpty(userSeed, newUUID())

	titleRunes := []rune(lastUserText)
	if len(titleRunes) > 30 {
		titleRunes = titleRunes[:30]
	}

	return map[string]any{
		"request_id":       newUUID(),
		"request_set_id":   recordID,
		"chat_record_id":   recordID,
		"session_id":       sessionID,
		"stream":           true,
		"chat_task":        "FREE_INPUT",
		"is_reply":         true,
		"is_retry":         false,
		"source":           1,
		"version":          "3",
		"session_type":     "qodercli",
		"agent_id":         "agent_common",
		"task_id":          "common",
		"code_language":    "",
		"chat_prompt":      "",
		"image_urls":       nil,
		"aliyun_user_type": "",
		"system":           "",
		"messages":         qoderMsgs,
		"tools":            toolsOut,
		"parameters":       params,
		"chat_context": map[string]any{
			"chatPrompt": "",
			"imageUrls":  nil,
			"extra": map[string]any{
				"context": []any{},
				"modelConfig": map[string]any{
					"key":          spec.UpstreamKey,
					"is_reasoning": enableThinking,
				},
				"originalContent": lastUserText,
			},
			"features": []any{},
			"text":     lastUserText,
		},
		"model_config": modelCfg,
		"business": map[string]any{
			"product":   "cli",
			"version":   cosyVer,
			"type":      "agent",
			"stage":     "start",
			"id":        recordID,
			"model_key": spec.UpstreamKey,
			"name":      string(titleRunes),
			"begin_at":  time.Now().UnixMilli(),
		},
	}, nil
}

type upstreamFailureClass struct {
	kind         string // "auth_lapsed" | "daily_node_limit" | "quota_exhausted" | "model_busy" | "other"
	retryAfterS  int
	isQueuedBusy bool
	message      string
	httpStatus   int
}

func classifyQoderError(httpStatus int, rawText string) upstreamFailureClass {
	clean := strings.ReplaceAll(rawText, `\"`, `"`)
	low := strings.ToLower(clean)

	// 1. Model busy (10605)
	if strings.Contains(clean, "10605") {
		waitSec := 2
		isQueued := strings.Contains(low, `"isqueued":true`) || strings.Contains(low, `"isqueued": true`)
		for _, key := range []string{`"waitTime":`, `"retryAfterSeconds":`} {
			if idx := strings.Index(clean, key); idx >= 0 {
				rest := strings.TrimSpace(clean[idx+len(key):])
				n := 0
				hasDigit := false
				for i := 0; i < len(rest) && rest[i] >= '0' && rest[i] <= '9'; i++ {
					n = n*10 + int(rest[i]-'0')
					hasDigit = true
				}
				if hasDigit && n > 0 {
					waitSec = n
					break
				}
			}
		}
		return upstreamFailureClass{
			kind:         "model_busy",
			retryAfterS:  waitSec,
			isQueuedBusy: isQueued,
			message:      "Qoder 模型繁忙排队中 (10605): " + truncate(rawText, 240),
			httpStatus:   http.StatusTooManyRequests,
		}
	}

	// 2. Daily chat node limit (110)
	if strings.Contains(clean, "Billing daily count exceeded") ||
		strings.Contains(clean, `"code":"110"`) ||
		strings.Contains(clean, `"code":110`) {
		now := time.Now()
		midnight := time.Date(now.Year(), now.Month(), now.Day()+1, 0, 0, 0, 0, now.Location())
		sec := int(midnight.Sub(now).Seconds())
		if sec < 60 {
			sec = 60
		}
		if sec > 6*3600 {
			sec = 6 * 3600
		}
		return upstreamFailureClass{
			kind:        "daily_node_limit",
			retryAfterS: sec,
			message:     "当前 Qoder 账号今日节点调用次数已达上限 (110)，自动冷却切换账号",
			httpStatus:  http.StatusTooManyRequests,
		}
	}

	// 3. Account Credits / quota exhausted (112 / pricingUrl)
	if strings.Contains(clean, "pricingUrl") ||
		strings.Contains(clean, `"code":"112"`) ||
		strings.Contains(clean, `"code":112`) {
		return upstreamFailureClass{
			kind:        "quota_exhausted",
			retryAfterS: 1800,
			message:     "当前 Qoder 账号 Credits 额度已耗尽 (112)，自动冷却 30 分钟并切换下一账号",
			httpStatus:  http.StatusTooManyRequests,
		}
	}

	// 4. Lapsed session / expired token (105 / 10019901001 / HTTP 401)
	if httpStatus == http.StatusUnauthorized ||
		strings.Contains(low, "login expired") ||
		strings.Contains(clean, `"code":"105"`) ||
		strings.Contains(clean, `"code":105`) ||
		strings.Contains(clean, "10019901001") {
		return upstreamFailureClass{
			kind:       "auth_lapsed",
			message:    "Qoder 登录态已过期 (105): " + truncate(rawText, 200),
			httpStatus: http.StatusUnauthorized,
		}
	}

	st := httpStatus
	if st < 400 {
		st = http.StatusBadGateway
	}
	return upstreamFailureClass{
		kind:       "other",
		message:    truncate(rawText, 400),
		httpStatus: st,
	}
}

func toPluginABIError(fc upstreamFailureClass) *pluginabi.Error {
	code := "upstream_error"
	switch fc.kind {
	case "auth_lapsed":
		code = "auth_error"
	case "quota_exhausted":
		code = "insufficient_quota"
	case "daily_node_limit", "model_busy":
		code = "rate_limit_exceeded"
	}
	return &pluginabi.Error{
		Code:              code,
		Message:           fc.message,
		Retryable:         fc.httpStatus == http.StatusTooManyRequests || fc.httpStatus >= 500,
		HTTPStatus:        fc.httpStatus,
		RetryAfterSeconds: fc.retryAfterS,
	}
}

func sanitizeInnerChunkJSON(innerRaw string) ([]byte, bool) {
	var chunk map[string]any
	if err := json.Unmarshal([]byte(innerRaw), &chunk); err != nil {
		return nil, false
	}
	if choices, ok := chunk["choices"].([]any); ok {
		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			delta, ok := cm["delta"].(map[string]any)
			if !ok {
				continue
			}
			if rc, ok := delta["reasoning_content"].(string); ok && rc != "" {
				delta["reasoning_content"] = cleanThinkingArtifacts(rc)
			}
			if ct, ok := delta["content"].(string); ok && ct != "" {
				for _, closeTag := range []string{"</thinking>\n\n", "</thinking>\n", "</thinking>", "</think>\n\n", "</think>"} {
					ct = strings.ReplaceAll(ct, closeTag, "")
				}
				delta["content"] = ct
			}
		}
	}
	out, err := json.Marshal(chunk)
	if err != nil {
		return []byte(innerRaw), true
	}
	return out, true
}

func (p *Plugin) openQoderStream(model string, payload []byte, storageJSON []byte, hostCallbackID string) (*openedQoderStream, error) {
	if len(payload) == 0 {
		return nil, pluginabi.NewError("invalid_request", "empty request payload", http.StatusBadRequest)
	}
	cfg := p.Config()
	var doc credentialFile
	if len(storageJSON) == 0 || json.Unmarshal(storageJSON, &doc) != nil {
		return nil, pluginabi.NewError("auth_error", "无法解析 Qoder 账号凭据，请先在 CPA 添加 Qoder 账号", http.StatusUnauthorized)
	}
	doc.ensureDefaults(cfg)
	if doc.chatToken() == "" {
		return nil, pluginabi.NewError("auth_error", "Qoder 账号缺少有效 token，请重新授权", http.StatusUnauthorized)
	}
	if doc.UID == "" {
		uid, name, email := fetchQoderUserInfo(doc.chatToken(), doc.Region)
		if uid != "" {
			doc.UID = uid
			doc.UserName = firstNonEmpty(doc.UserName, name)
			doc.Email = firstNonEmpty(doc.Email, email)
			_ = p.persistUpdatedCredential(hostCallbackID, doc)
		} else {
			doc.UID = "qoder-" + shortHash(doc.chatToken())
		}
	}

	spec := p.resolveModelSpec(model, doc)
	cosyVer := CurrentCosyVersion(cfg.CosyVersion)
	reqBodyMap, err := buildQoderChatPayload(payload, spec, doc, cosyVer)
	if err != nil {
		return nil, err
	}

	nodes := p.chatNodeCandidates(doc)
	if len(nodes) == 0 {
		nodes = []string{GetRegionConfig(doc.Region).GatewayBaseURL}
	}

	nodeIdx := 0
	relogged := false
	busyRetries := 0

	for {
		baseNode := strings.TrimRight(nodes[nodeIdx], "/")
		chatURL := baseNode + "/algo/api/v2/service/pro/sse/agent_chat_generation?FetchKeys=llm_model_result&AgentId=agent_common&Encode=1"

		nextReqID := newUUID()
		reqBodyMap["request_id"] = nextReqID
		reqBodyMap["chat_record_id"] = nextReqID
		rawReqJSON, err := json.Marshal(reqBodyMap)
		if err != nil {
			return nil, err
		}
		encodedBody := QoderEncodeBody(rawReqJSON)
		cosyHeaders, err := BuildCosyHeaders(encodedBody, chatURL, CosyCredentials{
			UserID:    doc.UID,
			AuthToken: doc.chatToken(),
			Name:      doc.UserName,
			Email:     doc.Email,
			MachineID: doc.MachineID,
		}, cfg.CosyVersion)
		if err != nil {
			return nil, err
		}

		httpReq, err := http.NewRequestWithContext(p.ctx, http.MethodPost, chatURL, bytes.NewReader(encodedBody))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		httpReq.Header.Set("Accept", "text/event-stream")
		httpReq.Header.Set("Cache-Control", "no-cache")
		httpReq.Header.Set("Accept-Encoding", "identity")
		httpReq.Header.Set("X-Model-Key", spec.UpstreamKey)
		httpReq.Header.Set("X-Model-Source", firstNonEmpty(spec.Source, "system"))
		httpReq.Header.Set("Cosy-Scene", "assistant")
		httpReq.Header.Set("Cosy-Business-Product", "cli")
		httpReq.Header.Set("Cosy-Business-Type", "agent")
		httpReq.Header.Set("Login-Version", "v2")
		for k, v := range cosyHeaders {
			httpReq.Header.Set(k, v)
		}

		resp, err := streamHTTPClient.Do(httpReq)
		if err != nil {
			return nil, pluginabi.NewError("network_error", "连接 Qoder 网关失败: "+err.Error(), http.StatusBadGateway)
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			fc := classifyQoderError(resp.StatusCode, string(errBytes))
			if fc.kind == "auth_lapsed" && !relogged {
				if renewed, errR := p.renewAccountCredential(doc, hostCallbackID, false); errR == nil {
					doc = renewed
					relogged = true
					continue
				}
			}
			if fc.kind == "daily_node_limit" && nodeIdx+1 < len(nodes) {
				nodeIdx++
				continue
			}
			if fc.kind == "model_busy" && !fc.isQueuedBusy && busyRetries < 2 && fc.retryAfterS <= 5 {
				busyRetries++
				time.Sleep(time.Duration(fc.retryAfterS) * time.Second)
				continue
			}
			return nil, toPluginABIError(fc)
		}

		// Peek first meaningful SSE data event before committing the stream so envelope-wrapped
		// errors (105 Login expired / 110 Daily limit / 112 Quota exhausted / 10605 Busy) can recover or rotate.
		reader := bufio.NewReaderSize(resp.Body, 64*1024)
		var firstChunks [][]byte
		doneAlready := false
		var preflightErr *upstreamFailureClass

		for len(firstChunks) == 0 && !doneAlready && preflightErr == nil {
			lineBytes, readErr := reader.ReadBytes('\n')
			line := strings.TrimSpace(string(lineBytes))
			if strings.HasPrefix(line, "data:") {
				dataStr := strings.TrimSpace(line[5:])
				if dataStr == "[DONE]" {
					doneAlready = true
					break
				}
				var env sseOuterEnvelope
				if json.Unmarshal([]byte(dataStr), &env) == nil {
					if env.StatusCodeValue != 0 && env.StatusCodeValue != 200 {
						fc := classifyQoderError(env.StatusCodeValue, env.Body)
						preflightErr = &fc
						break
					}
					if env.Body == "[DONE]" {
						doneAlready = true
						break
					}
					if env.Body != "" {
						if cleanChunk, ok := sanitizeInnerChunkJSON(env.Body); ok {
							firstChunks = append(firstChunks, cleanChunk)
						}
					}
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					doneAlready = true
					break
				}
				resp.Body.Close()
				return nil, pluginabi.NewError("stream_read_error", "读取 Qoder 流失败: "+readErr.Error(), http.StatusBadGateway)
			}
		}

		if preflightErr != nil {
			resp.Body.Close()
			if preflightErr.kind == "auth_lapsed" && !relogged {
				if renewed, errR := p.renewAccountCredential(doc, hostCallbackID, false); errR == nil {
					doc = renewed
					relogged = true
					continue
				}
			}
			if preflightErr.kind == "daily_node_limit" && nodeIdx+1 < len(nodes) {
				nodeIdx++
				continue
			}
			if preflightErr.kind == "model_busy" && !preflightErr.isQueuedBusy && busyRetries < 2 && preflightErr.retryAfterS <= 5 {
				busyRetries++
				time.Sleep(time.Duration(preflightErr.retryAfterS) * time.Second)
				continue
			}
			return nil, toPluginABIError(*preflightErr)
		}

		if nodeIdx > 0 && doc.ChatNodeURL != baseNode {
			doc.ChatNodeURL = baseNode
			_ = p.persistUpdatedCredential(hostCallbackID, doc)
		}

		return &openedQoderStream{
			firstPayloads: firstChunks,
			doneAlready:   doneAlready,
			reader:        reader,
			closer:        resp.Body,
		}, nil
	}
}

func (p *Plugin) handleExecuteStream(raw []byte) (any, error) {
	var req rpcExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode executor.execute_stream: %w", err)
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	opened, err := p.openQoderStream(req.Model, payload, req.StorageJSON, req.HostCallbackID)
	if err != nil {
		return nil, err
	}

	headers := http.Header{}
	headers.Set("Content-Type", "text/event-stream")
	headers.Set("Cache-Control", "no-cache")
	headers.Set("Connection", "keep-alive")

	streamID := strings.TrimSpace(req.StreamID)
	if streamID == "" {
		streamID = newUUID()
	}

	go func() {
		defer opened.closer.Close()

		for _, chunk := range opened.firstPayloads {
			frame := append([]byte("data: "), chunk...)
			frame = append(frame, '\n', '\n')
			if emitErr := p.emitStreamChunk(streamID, frame); emitErr != nil {
				_ = p.closeStream(streamID, emitErr)
				return
			}
		}
		if opened.doneAlready {
			_ = p.emitStreamChunk(streamID, []byte("data: [DONE]\n\n"))
			_ = p.closeStream(streamID, nil)
			return
		}

		for {
			lineBytes, readErr := opened.reader.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if strings.HasPrefix(line, "data:") {
					dataStr := strings.TrimSpace(line[5:])
					if dataStr == "[DONE]" {
						break
					}
					var env sseOuterEnvelope
					if json.Unmarshal([]byte(dataStr), &env) == nil {
						if env.StatusCodeValue != 0 && env.StatusCodeValue != 200 {
							fc := classifyQoderError(env.StatusCodeValue, env.Body)
							_ = p.closeStream(streamID, toPluginABIError(fc))
							return
						}
						if env.Body == "[DONE]" {
							// Qoder keeps the HTTP socket open after [DONE]; break immediately.
							break
						}
						if env.Body != "" {
							if cleanChunk, ok := sanitizeInnerChunkJSON(env.Body); ok {
								frame := append([]byte("data: "), cleanChunk...)
								frame = append(frame, '\n', '\n')
								if emitErr := p.emitStreamChunk(streamID, frame); emitErr != nil {
									_ = p.closeStream(streamID, emitErr)
									return
								}
							}
						}
					}
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					_ = p.closeStream(streamID, readErr)
					return
				}
				break
			}
		}

		_ = p.emitStreamChunk(streamID, []byte("data: [DONE]\n\n"))
		_ = p.closeStream(streamID, nil)
	}()

	return rpcExecutorStreamResponse{Headers: headers}, nil
}

func (p *Plugin) handleExecute(raw []byte) (any, error) {
	var req rpcExecutorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, fmt.Errorf("decode executor.execute: %w", err)
	}
	payload := req.Payload
	if len(payload) == 0 {
		payload = req.OriginalRequest
	}
	opened, err := p.openQoderStream(req.Model, payload, req.StorageJSON, req.HostCallbackID)
	if err != nil {
		return nil, err
	}
	defer opened.closer.Close()

	type accToolCall struct {
		ID   string
		Name string
		Args strings.Builder
	}

	var (
		respID       = "chatcmpl-" + shortHash(newUUID())
		respModel    = req.Model
		created      = time.Now().Unix()
		contentBuf   strings.Builder
		reasoningBuf strings.Builder
		finishReason = "stop"
		usageObj     any
		toolOrder    []int
		toolsByIdx   = map[int]*accToolCall{}
	)

	consumeChunk := func(chunkBytes []byte) {
		var chunk struct {
			ID      string `json:"id"`
			Model   string `json:"model"`
			Created int64  `json:"created"`
			Usage   any    `json:"usage"`
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    *int   `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal(chunkBytes, &chunk) != nil {
			return
		}
		if chunk.ID != "" {
			respID = chunk.ID
		}
		if chunk.Model != "" {
			respModel = chunk.Model
		}
		if chunk.Created > 0 {
			created = chunk.Created
		}
		if chunk.Usage != nil {
			usageObj = chunk.Usage
		}
		if len(chunk.Choices) > 0 {
			c := chunk.Choices[0]
			if c.Delta.ReasoningContent != "" {
				reasoningBuf.WriteString(c.Delta.ReasoningContent)
			}
			if c.Delta.Content != "" {
				contentBuf.WriteString(c.Delta.Content)
			}
			for pos, tc := range c.Delta.ToolCalls {
				idx := pos
				if tc.Index != nil {
					idx = *tc.Index
				}
				entry, exists := toolsByIdx[idx]
				if !exists {
					entry = &accToolCall{}
					toolsByIdx[idx] = entry
					toolOrder = append(toolOrder, idx)
				}
				if tc.ID != "" && entry.ID == "" {
					entry.ID = tc.ID
				}
				if tc.Function.Name != "" && entry.Name == "" {
					entry.Name = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					entry.Args.WriteString(tc.Function.Arguments)
				}
			}
			if c.FinishReason != "" {
				finishReason = c.FinishReason
			}
		}
	}

	for _, c := range opened.firstPayloads {
		consumeChunk(c)
	}
	if !opened.doneAlready {
		for {
			lineBytes, readErr := opened.reader.ReadBytes('\n')
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if strings.HasPrefix(line, "data:") {
					dataStr := strings.TrimSpace(line[5:])
					if dataStr == "[DONE]" {
						break
					}
					var env sseOuterEnvelope
					if json.Unmarshal([]byte(dataStr), &env) == nil {
						if env.StatusCodeValue != 0 && env.StatusCodeValue != 200 {
							return nil, toPluginABIError(classifyQoderError(env.StatusCodeValue, env.Body))
						}
						if env.Body == "[DONE]" {
							break
						}
						if env.Body != "" {
							if cleanChunk, ok := sanitizeInnerChunkJSON(env.Body); ok {
								consumeChunk(cleanChunk)
							}
						}
					}
				}
			}
			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					return nil, readErr
				}
				break
			}
		}
	}

	msg := map[string]any{
		"role":    "assistant",
		"content": contentBuf.String(),
	}
	if reasoningBuf.Len() > 0 {
		msg["reasoning_content"] = reasoningBuf.String()
	}
	if len(toolOrder) > 0 {
		tcs := make([]map[string]any, 0, len(toolOrder))
		for _, idx := range toolOrder {
			t := toolsByIdx[idx]
			id := firstNonEmpty(t.ID, "call_"+shortHash(newUUID()))
			tcs = append(tcs, map[string]any{
				"id":   id,
				"type": "function",
				"function": map[string]any{
					"name":      t.Name,
					"arguments": t.Args.String(),
				},
			})
		}
		msg["tool_calls"] = tcs
		if contentBuf.Len() == 0 {
			msg["content"] = nil
		}
		if finishReason == "stop" {
			finishReason = "tool_calls"
		}
	}

	finalResp := map[string]any{
		"id":      respID,
		"object":  "chat.completion",
		"created": created,
		"model":   respModel,
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       msg,
				"finish_reason": finishReason,
			},
		},
	}
	if usageObj != nil {
		finalResp["usage"] = usageObj
	}

	outBytes, err := json.Marshal(finalResp)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	return pluginapi.ExecutorResponse{Payload: outBytes, Headers: h}, nil
}
