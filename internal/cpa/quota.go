package cpa

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

type qoderQuotaBucketRaw struct {
	Total     *float64 `json:"total"`
	Cap       *float64 `json:"cap"`
	Used      *float64 `json:"used"`
	Remaining *float64 `json:"remaining"`
	Unit      string   `json:"unit"`
}

type qoderQuotaUsagePayload struct {
	UserQuota                 *qoderQuotaBucketRaw  `json:"userQuota"`
	AddOnQuota                *qoderQuotaBucketRaw  `json:"addOnQuota"`
	OrgResourcePackage        *qoderQuotaBucketRaw  `json:"orgResourcePackage"`
	DedicatedResourcePackages []qoderQuotaBucketRaw `json:"dedicatedResourcePackages"`
	ExpiresAt                 int64                 `json:"expiresAt"`
	UserType                  string                `json:"user_type"`
	PlanName                  string                `json:"plan_name"`
}

type accountQuotaSummary struct {
	PlanName       string  `json:"plan_name"`
	UserTotal      float64 `json:"user_total"`
	UserUsed       float64 `json:"user_used"`
	UserRemaining  float64 `json:"user_remaining"`
	AddOnTotal     float64 `json:"addon_total"`
	AddOnRemaining float64 `json:"addon_remaining"`
	OrgRemaining   float64 `json:"org_remaining"`
	TotalRemaining float64 `json:"total_remaining"`
	ExpiresAtISO   string  `json:"expires_at,omitempty"`
}

func (p *Plugin) fetchAccountQuota(doc credentialFile, hostCallbackID string) (accountQuotaSummary, qoderQuotaUsagePayload, error) {
	cfg := p.Config()
	doc.ensureDefaults(cfg)
	reg := GetRegionConfig(doc.Region)

	var out accountQuotaSummary
	var parsed qoderQuotaUsagePayload

	token := doc.usageToken()
	if token == "" {
		return out, parsed, fmt.Errorf("账号 %s 缺少可用 token", doc.AccountID)
	}

	doFetch := func(bearer string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, reg.OpenAPIBaseURL+"/api/v2/quota/usage", nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "Qoder")
		resp, err := httpClient.Do(req)
		if err != nil {
			return nil, nil, err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		return resp, raw, nil
	}

	resp, raw, err := doFetch(token)
	if err != nil {
		return out, parsed, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if renewed, errR := p.renewAccountCredential(doc, hostCallbackID, !doc.DeviceChat); errR == nil {
			doc = renewed
			resp, raw, err = doFetch(doc.usageToken())
			if err != nil {
				return out, parsed, err
			}
		}
	}
	if resp.StatusCode != http.StatusOK {
		return out, parsed, fmt.Errorf("查询 Qoder 额度返回 HTTP %d: %s", resp.StatusCode, truncate(string(raw), 160))
	}

	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &env) == nil && len(env.Data) > 0 && env.Data[0] == '{' {
		_ = json.Unmarshal(env.Data, &parsed)
	} else {
		_ = json.Unmarshal(raw, &parsed)
	}

	planName := firstNonEmpty(parsed.PlanName, parsed.UserType)
	if planName == "" {
		planName = p.fetchPlanNameBestEffort(reg.OpenAPIBaseURL, doc.usageToken(), reg.Name)
	}
	out.PlanName = planName

	if b := parsed.UserQuota; b != nil {
		if b.Total != nil {
			out.UserTotal = round2(*b.Total)
		}
		if b.Used != nil {
			out.UserUsed = round2(*b.Used)
		}
		if b.Remaining != nil {
			out.UserRemaining = round2(*b.Remaining)
			out.TotalRemaining += *b.Remaining
		}
	}
	if b := parsed.AddOnQuota; b != nil {
		if b.Total != nil {
			out.AddOnTotal = round2(*b.Total)
		}
		if b.Remaining != nil {
			out.AddOnRemaining = round2(*b.Remaining)
			out.TotalRemaining += *b.Remaining
		}
	}
	if b := parsed.OrgResourcePackage; b != nil && b.Remaining != nil {
		out.OrgRemaining = round2(*b.Remaining)
		out.TotalRemaining += *b.Remaining
	}
	for _, pkg := range parsed.DedicatedResourcePackages {
		if pkg.Remaining != nil {
			out.TotalRemaining += *pkg.Remaining
		}
	}
	out.TotalRemaining = round2(out.TotalRemaining)
	if parsed.ExpiresAt > 0 && parsed.ExpiresAt < 8_640_000_000_000_000 {
		out.ExpiresAtISO = time.UnixMilli(parsed.ExpiresAt).UTC().Format(time.RFC3339)
	}
	return out, parsed, nil
}

func (p *Plugin) fetchPlanNameBestEffort(openAPIBase, bearer, fallback string) string {
	req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, openAPIBase+"/api/v2/user/plan", nil)
	if err != nil {
		return fallback
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Qoder")
	resp, err := httpClient.Do(req)
	if err != nil {
		return fallback
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fallback
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	var plan struct {
		UserType string `json:"user_type"`
		UserType2 string `json:"userType"`
		PlanName string `json:"plan_name"`
		TierName string `json:"tier_name"`
		Data     struct {
			UserType string `json:"user_type"`
			PlanName string `json:"plan_name"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &plan) == nil {
		if v := firstNonEmpty(plan.PlanName, plan.TierName, plan.UserType, plan.UserType2, plan.Data.PlanName, plan.Data.UserType); v != "" {
			return v
		}
	}
	return fallback
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func bucketFraction(b *qoderQuotaBucketRaw) float64 {
	if b == nil {
		return 0
	}
	var total float64
	if b.Total != nil && *b.Total > 0 {
		total = *b.Total
	} else if b.Cap != nil && *b.Cap > 0 {
		total = *b.Cap
	} else if b.Remaining != nil && b.Used != nil && (*b.Remaining+*b.Used) > 0 {
		total = *b.Remaining + *b.Used
	}
	if total <= 0 || b.Remaining == nil {
		if b.Remaining != nil && *b.Remaining > 0 {
			return 1
		}
		return 0
	}
	f := *b.Remaining / total
	if f < 0 {
		f = 0
	}
	if f > 1 {
		f = 1
	}
	return math.Round(f*10000) / 10000
}

func (p *Plugin) handleQuotaIdentifier() (any, error) {
	return rpcIdentifierResponse{
		Identifier:          ProviderID,
		Identifiers:         []string{ProviderID},
		CredentialProviders: []string{ProviderID},
	}, nil
}

func (p *Plugin) handleQuotaDescribe() (any, error) {
	return pluginapi.QuotaDescribeResponse{
		SupportedProviders: []string{ProviderID},
		DisplayName:        "Qoder Credits 额度",
		SupportsReset:      false,
	}, nil
}

func (p *Plugin) handleQuotaFetch(raw []byte) (any, error) {
	var req pluginapi.QuotaFetchRequest
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &req)
	}
	var doc credentialFile
	if len(req.StorageJSON) == 0 || json.Unmarshal(req.StorageJSON, &doc) != nil {
		return nil, fmt.Errorf("无法解析 Qoder 账号凭据")
	}
	summary, rawQuota, err := p.fetchAccountQuota(doc, "")
	if err != nil {
		return nil, err
	}

	var buckets []pluginapi.QuotaBucket
	if rawQuota.UserQuota != nil {
		desc := fmt.Sprintf("剩余 %.2f", summary.UserRemaining)
		if summary.UserTotal > 0 {
			desc = fmt.Sprintf("剩余 %.2f / %.2f Credits", summary.UserRemaining, summary.UserTotal)
		}
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "套餐额度",
			RemainingFraction: bucketFraction(rawQuota.UserQuota),
			ResetTime:         summary.ExpiresAtISO,
			Description:       desc,
		})
	}
	if rawQuota.AddOnQuota != nil {
		desc := fmt.Sprintf("剩余 %.2f Credits", summary.AddOnRemaining)
		if summary.AddOnTotal > 0 {
			desc = fmt.Sprintf("剩余 %.2f / %.2f Credits", summary.AddOnRemaining, summary.AddOnTotal)
		}
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "加油包 / 签到积分",
			RemainingFraction: bucketFraction(rawQuota.AddOnQuota),
			Description:       desc,
		})
	}
	if rawQuota.OrgResourcePackage != nil && summary.OrgRemaining > 0 {
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "组织资源包",
			RemainingFraction: bucketFraction(rawQuota.OrgResourcePackage),
			Description:       fmt.Sprintf("剩余 %.2f Credits", summary.OrgRemaining),
		})
	}
	if len(buckets) == 0 {
		buckets = append(buckets, pluginapi.QuotaBucket{
			Window:            "总可用 Credits",
			RemainingFraction: 0,
			Description:       fmt.Sprintf("剩余 %.2f Credits", summary.TotalRemaining),
		})
	}

	metrics := []pluginapi.QuotaMetric{
		{Key: "total_remaining", Label: "总剩余 Credits", Value: summary.TotalRemaining, Format: "number"},
		{Key: "user_remaining", Label: "套餐剩余", Value: summary.UserRemaining, Format: "number"},
		{Key: "addon_remaining", Label: "签到/加油包", Value: summary.AddOnRemaining, Format: "number"},
	}
	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     summary.PlanName,
			TierName: summary.PlanName,
		},
		Summary: metrics,
		Groups: []pluginapi.QuotaGroup{
			{DisplayName: "Qoder Credits", Buckets: buckets},
		},
	}, nil
}
