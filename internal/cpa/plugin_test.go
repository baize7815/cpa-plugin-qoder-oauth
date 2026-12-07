package cpa

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

func TestQoderEncodeDecodeRoundtrip(t *testing.T) {
	cases := [][]byte{
		{},
		[]byte("a"),
		[]byte("ab"),
		[]byte("abc"),
		[]byte("abcd"),
		[]byte(`{"messages":[{"role":"user","content":"你好 Qoder CN 多账号轮询与每日签到！"}]}`),
		bytes.Repeat([]byte("0123456789abcdef"), 128),
	}
	for i, tc := range cases {
		enc := QoderEncodeBody(tc)
		if len(tc) > 0 && bytes.Equal(enc, tc) {
			t.Fatalf("case %d: expected encoded body to differ from plaintext", i)
		}
		dec, err := QoderDecodeBody(enc)
		if err != nil {
			t.Fatalf("case %d: decode failed: %v", i, err)
		}
		if !bytes.Equal(dec, tc) {
			t.Fatalf("case %d: roundtrip mismatch: got %q, want %q", i, string(dec), string(tc))
		}
	}
}

func TestBuildCosyHeaders(t *testing.T) {
	body := QoderEncodeBody([]byte(`{"hello":"qoder"}`))
	reqURL := "https://gateway.qoder.com.cn/algo/api/v2/service/pro/sse/agent_chat_generation?Encode=1"
	headers, err := BuildCosyHeaders(body, reqURL, CosyCredentials{
		UserID:    "u-12345",
		AuthToken: "dt-test-token",
		Name:      "Tester",
		Email:     "tester@qoder.com.cn",
		MachineID: "11111111-2222-4333-8444-555555555555",
	}, "1.1.96")
	if err != nil {
		t.Fatalf("BuildCosyHeaders error: %v", err)
	}
	auth := headers["Authorization"]
	if !strings.HasPrefix(auth, "Bearer COSY.") {
		t.Fatalf("unexpected Authorization header: %s", auth)
	}
	parts := strings.Split(strings.TrimPrefix(auth, "Bearer "), ".")
	if len(parts) != 3 || len(parts[2]) != 32 {
		t.Fatalf("invalid COSY bearer token parts: %v", parts)
	}
	if headers["Cosy-Sigpath"] != "/api/v2/service/pro/sse/agent_chat_generation" {
		t.Fatalf("expected /algo stripped in Cosy-Sigpath, got %s", headers["Cosy-Sigpath"])
	}
	if headers["Cosy-Key"] == "" || headers["Cosy-User"] != "u-12345" {
		t.Fatalf("missing Cosy-Key or Cosy-User")
	}
}

func TestNextCheckinFireTimeDualWindow(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)

	// Before 09:00 -> fires at 09:00:05 today
	t08 := time.Date(2026, 12, 8, 8, 30, 0, 0, loc)
	next1 := nextCheckinFireTime(t08, "09:00", loc)
	if next1.Hour() != 9 || next1.Minute() != 0 {
		t.Fatalf("expected 09:00, got %v", next1)
	}

	// At 09:01 (after 09:00 pre-check) -> automatically fires at 10:05:05 today for Qoder's 10:00 reset window!
	t0901 := time.Date(2026, 12, 8, 9, 1, 0, 0, loc)
	next2 := nextCheckinFireTime(t0901, "09:00", loc)
	if next2.Day() != 8 || next2.Hour() != 10 || next2.Minute() != 5 {
		t.Fatalf("expected 10:05 follow-up on same day, got %v", next2)
	}

	// At 10:10 -> fires tomorrow at 09:00:05
	t1010 := time.Date(2026, 12, 8, 10, 10, 0, 0, loc)
	next3 := nextCheckinFireTime(t1010, "09:00", loc)
	if next3.Day() != 9 || next3.Hour() != 9 || next3.Minute() != 0 {
		t.Fatalf("expected tomorrow 09:00, got %v", next3)
	}
}

func TestDailyCampaignClassification(t *testing.T) {
	nowMS := time.Date(2026, 12, 8, 10, 10, 0, 0, time.UTC).UnixMilli()
	rows := []map[string]any{
		{
			"campaignId":  "promo-sonus",
			"actionType":  "CLAIM_BENEFIT",
			"claimStatus": "CLAIMABLE",
			"title":       "Daily Sonus 100 Credits",
			"benefit":     map[string]any{"kind": "CREDITS", "amount": float64(100)},
		},
		{
			"campaignId":  "daily-100",
			"actionType":  "CLAIM_BENEFIT",
			"claimStatus": "CLAIMABLE",
			"title":       "每日签到领 100 Credits",
			"benefit": map[string]any{
				"kind":     "CREDITS",
				"amount":   float64(100),
				"validity": map[string]any{"days": float64(30)},
			},
		},
	}
	target, already := pickDailyCampaignRow(rows, nowMS)
	if already || target == nil || target["campaignId"] != "daily-100" {
		t.Fatalf("expected daily-100, got target=%v already=%v", target, already)
	}
}

func TestBuildQoderChatPayloadAndErrorClassification(t *testing.T) {
	openAIReq := `{
		"model": "qoder/Qwen3.7-Plus",
		"messages": [
			{"role": "system", "content": "You are helpful."},
			{"role": "user", "content": "Run tool"},
			{"role": "assistant", "content": null, "tool_calls": [{"id": "call|bad:id", "type": "function", "function": {"name": "ls", "arguments": "{}"}}]},
			{"role": "tool", "tool_call_id": "call|bad:id", "content": "ok"}
		]
	}`
	doc := credentialFile{UID: "u-1", MachineID: newUUID()}
	spec := seedModelsCN[2]
	out, err := buildQoderChatPayload([]byte(openAIReq), spec, doc, "1.1.96")
	if err != nil {
		t.Fatalf("buildQoderChatPayload failed: %v", err)
	}
	msgs, _ := out["messages"].([]map[string]any)
	if len(msgs) != 4 || msgs[0]["role"] != "system" {
		t.Fatalf("expected 4 messages with leading system, got %v", msgs)
	}
	// Assistant content with tool_calls must be " " rather than null/empty
	if msgs[2]["content"] != " " {
		t.Fatalf("expected space placeholder for tool_call assistant turn, got %#v", msgs[2]["content"])
	}
	tcs := msgs[2]["tool_calls"].([]map[string]any)
	mappedID := tcs[0]["id"].(string)
	if !validToolIDRe.MatchString(mappedID) || msgs[3]["tool_call_id"] != mappedID {
		t.Fatalf("tool call IDs not consistently sanitized: %q vs %q", mappedID, msgs[3]["tool_call_id"])
	}

	if fc := classifyQoderError(403, `{"code":"112","pricingUrl":"https://qoder.com.cn/pricing"}`); fc.kind != "quota_exhausted" || fc.httpStatus != http.StatusTooManyRequests || fc.retryAfterS != 1800 {
		t.Fatalf("unexpected 112 classification: %+v", fc)
	}
	if fc := classifyQoderError(403, `{"code":"110","message":"Billing daily count exceeded"}`); fc.kind != "daily_node_limit" || fc.httpStatus != http.StatusTooManyRequests {
		t.Fatalf("unexpected 110 classification: %+v", fc)
	}
	if fc := classifyQoderError(403, `{"code":"105","message":"Login expired"}`); fc.kind != "auth_lapsed" || fc.httpStatus != http.StatusUnauthorized {
		t.Fatalf("unexpected 105 classification: %+v", fc)
	}
}

func TestPluginRegisterAndLoginStart(t *testing.T) {
	p := NewPlugin(nil)
	defer func() { _, _ = p.HandleMethod(pluginabi.MethodPluginShutdown, nil) }()

	regRaw, _ := json.Marshal(map[string]any{
		"config_yaml": []byte("region: cn\nmodel_prefix: qoder\ncheckin_time: \"09:00\"\n"),
	})
	res, err := p.HandleMethod(pluginabi.MethodPluginRegister, regRaw)
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	reg := res.(rpcRegistration)
	if reg.SchemaVersion != pluginabi.SchemaVersion || !reg.Capabilities.AuthProvider || !reg.Capabilities.Executor {
		t.Fatalf("unexpected registration: %+v", reg)
	}

	loginRes, err := p.HandleMethod(pluginabi.MethodAuthLoginStart, nil)
	if err != nil {
		t.Fatalf("auth.login.start failed: %v", err)
	}
	start := loginRes.(pluginapi.AuthLoginStartResponse)
	if !strings.HasPrefix(start.URL, "https://qoder.cn/device/selectAccounts?") || start.State == "" {
		t.Fatalf("unexpected login URL: %+v", start)
	}
}
