package cpa

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	campaignsPath = "/sash/api/v1/me/campaigns"
	umidCacheTTL  = 45 * time.Minute
)

type umidRiskIdentity struct {
	MachineToken string
	MachineCode  string
	MachineType  string
	FetchedAt    time.Time
}

type CheckinAccountResult struct {
	AccountID string  `json:"account_id"`
	Label     string  `json:"label"`
	Region    string  `json:"region"`
	Status    string  `json:"status"` // "claimed" | "already" | "blocked" | "pending_window" | "unissued" | "error"
	Message   string  `json:"message"`
	Delta     float64 `json:"delta,omitempty"`
	After     float64 `json:"after_credits,omitempty"`
	At        string  `json:"at"`
}

var (
	umidMu       sync.Mutex
	umidMemCache = map[string]umidRiskIdentity{}

	checkinRunMu      sync.Mutex
	lastBatchResults  []CheckinAccountResult
	lastBatchAt       string
	nextScheduledText string
)

func loadCheckinLocation(tzName string) *time.Location {
	if strings.TrimSpace(tzName) != "" {
		if loc, err := time.LoadLocation(strings.TrimSpace(tzName)); err == nil {
			return loc
		}
	}
	if loc, err := time.LoadLocation("Asia/Shanghai"); err == nil {
		return loc
	}
	// Fallback for minimal Docker / Alpine images without tzdata installed.
	return time.FixedZone("CST", 8*3600)
}

func parseCheckinHHMM(s string) (hour, minute int) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) == 2 {
		h := parseDigits(parts[0])
		m := parseDigits(parts[1])
		if h >= 0 && h <= 23 && m >= 0 && m <= 59 {
			return h, m
		}
	}
	return 9, 0
}

// nextCheckinFireTime computes the next scheduled check-in fire time.
// Notice: Qoder's daily 100 Credits campaign resets at 10:00 UTC+8!
// If the user sets checkin_time earlier than 10:00 (e.g. 09:00), we fire at 09:00 (catching any unclaimed
// yesterday's window before 10:00 reset) AND also fire at 10:05 UTC+8 so today's new 10:00 window is never missed.
func nextCheckinFireTime(now time.Time, hhmm string, loc *time.Location) time.Time {
	nowLocal := now.In(loc)
	h, m := parseCheckinHHMM(hhmm)

	var candidates []time.Time
	primaryToday := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), h, m, 5, 0, loc)
	primaryTomorrow := primaryToday.AddDate(0, 0, 1)
	if primaryToday.After(nowLocal) {
		candidates = append(candidates, primaryToday)
	}
	candidates = append(candidates, primaryTomorrow)

	if h < 10 {
		windowToday := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 10, 5, 5, 0, loc)
		windowTomorrow := windowToday.AddDate(0, 0, 1)
		if windowToday.After(nowLocal) {
			candidates = append(candidates, windowToday)
		}
		candidates = append(candidates, windowTomorrow)
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].Before(candidates[j])
	})
	return candidates[0]
}

func (p *Plugin) startCheckinScheduler() {
	p.checkinOnce.Do(func() {
		go p.checkinSchedulerLoop()
	})
}

func (p *Plugin) checkinSchedulerLoop() {
	for {
		cfg := p.Config()
		loc := loadCheckinLocation(cfg.CheckinTimezone)
		if !cfg.CheckinEnabled {
			checkinRunMu.Lock()
			nextScheduledText = "已关闭（可在 config.yaml 设置 checkin_enabled: true 开启）"
			checkinRunMu.Unlock()
			select {
			case <-p.ctx.Done():
				return
			case <-p.checkinWake:
				continue
			}
		}

		nextAt := nextCheckinFireTime(time.Now(), cfg.CheckinTime, loc)
		checkinRunMu.Lock()
		nextScheduledText = nextAt.Format("2006-01-02 15:04:05 MST")
		checkinRunMu.Unlock()

		waitDur := time.Until(nextAt)
		if waitDur < time.Second {
			waitDur = time.Second
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return
		case <-p.checkinWake:
			timer.Stop()
			continue
		case <-timer.C:
		}

		if !p.Config().CheckinEnabled {
			continue
		}
		results := p.RunCheckinAll("", "")

		// If we are inside the 10:00–10:50 UTC+8 rollout window and any account reported "unissued",
		// retry politely up to 2 more times (every 15 minutes) to handle upstream campaign rollout delay.
		nowCST := time.Now().In(loadCheckinLocation("Asia/Shanghai"))
		if nowCST.Hour() == 10 {
			for retry := 0; retry < 2; retry++ {
				needRetry := false
				for _, r := range results {
					if r.Status == "unissued" {
						needRetry = true
						break
					}
				}
				if !needRetry {
					break
				}
				retryTimer := time.NewTimer(15 * time.Minute)
				select {
				case <-p.ctx.Done():
					retryTimer.Stop()
					return
				case <-retryTimer.C:
				}
				if time.Now().In(loadCheckinLocation("Asia/Shanghai")).Hour() != 10 {
					break
				}
				results = p.RunCheckinAll("", "")
			}
		}
	}
}

func (p *Plugin) GetCheckinStatusSnapshot() (nextRun string, lastRun string, results []CheckinAccountResult) {
	checkinRunMu.Lock()
	defer checkinRunMu.Unlock()
	copied := make([]CheckinAccountResult, len(lastBatchResults))
	copy(copied, lastBatchResults)
	return nextScheduledText, lastBatchAt, copied
}

// RunCheckinAll executes daily check-in for all enabled accounts (or a specific accountID if non-empty).
func (p *Plugin) RunCheckinAll(hostCallbackID string, targetAccountID string) []CheckinAccountResult {
	docs := p.listStoredCredentials(hostCallbackID)
	var results []CheckinAccountResult
	for _, doc := range docs {
		if doc.Disabled && targetAccountID == "" {
			continue
		}
		if targetAccountID != "" && !strings.EqualFold(doc.AccountID, targetAccountID) {
			continue
		}
		res, updatedDoc := p.checkinSingleAccount(doc, hostCallbackID)
		_ = p.persistUpdatedCredential(hostCallbackID, updatedDoc)
		results = append(results, res)
	}
	checkinRunMu.Lock()
	lastBatchResults = results
	lastBatchAt = time.Now().In(loadCheckinLocation(p.Config().CheckinTimezone)).Format("2006-01-02 15:04:05")
	checkinRunMu.Unlock()
	return results
}

func extractCampaignTopUID(raw []byte) string {
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil {
		return ""
	}
	for _, m := range []map[string]any{top, asMap(top["data"])} {
		if m == nil {
			continue
		}
		for _, k := range []string{"uid", "userId", "user_id"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

func parseCampaignTimeMS(v any) (int64, bool) {
	switch t := v.(type) {
	case float64:
		if t <= 0 {
			return 0, false
		}
		if t < 100_000_000_000 {
			return int64(t * 1000), true
		}
		return int64(t), true
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false
		}
		if parsed, err := time.Parse(time.RFC3339, s); err == nil {
			return parsed.UnixMilli(), true
		}
	}
	return 0, false
}

func extractCampaignRows(raw []byte) []map[string]any {
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil {
		return nil
	}
	for _, m := range []map[string]any{top, asMap(top["data"])} {
		if m == nil {
			continue
		}
		if arr, ok := m["campaigns"].([]any); ok {
			out := make([]map[string]any, 0, len(arr))
			for _, item := range arr {
				if rm, ok := item.(map[string]any); ok {
					out = append(out, rm)
				}
			}
			return out
		}
	}
	return nil
}

func campaignTitleText(row map[string]any) string {
	var parts []string
	if placements, ok := row["placements"].([]any); ok {
		for _, locale := range []string{"zh", "en"} {
			for _, kind := range []string{"POPUP", "USAGE"} {
				found := ""
				for _, pl := range placements {
					pm := asMap(pl)
					if pm == nil || pm["type"] != kind {
						continue
					}
					locMap := asMap(asMap(pm["content"])[locale])
					if locMap != nil {
						if t, _ := locMap["title"].(string); strings.TrimSpace(t) != "" {
							found = strings.TrimSpace(t)
							break
						}
					}
				}
				if found != "" {
					parts = append(parts, found)
					break
				}
			}
		}
	}
	if t, _ := row["title"].(string); strings.TrimSpace(t) != "" {
		parts = append(parts, strings.TrimSpace(t))
	}
	return strings.ToLower(strings.Join(parts, " "))
}

func isDailyCreditsCampaign(row map[string]any, nowMS int64) bool {
	if row == nil {
		return false
	}
	actionType, _ := row["actionType"].(string)
	cid, _ := row["campaignId"].(string)
	benefit := asMap(row["benefit"])
	if actionType != "CLAIM_BENEFIT" || strings.TrimSpace(cid) == "" || benefit == nil {
		return false
	}
	kind, _ := benefit["kind"].(string)
	if !strings.EqualFold(kind, "CREDITS") {
		return false
	}

	// Exclude model-scoped promos (e.g. Sonus / SOTA)
	if scope := asMap(benefit["modelScope"]); len(scope) > 0 {
		series := asMap(scope["modelSeries"])
		if series == nil || series["key"] != "ALL_MODELS" {
			return false
		}
	}
	title := campaignTitleText(row)
	if strings.Contains(title, "sonus") || strings.Contains(title, "sota") {
		return false
	}

	if startMS, ok := parseCampaignTimeMS(row["startAt"]); ok && startMS > nowMS {
		return false
	}
	if endMS, ok := parseCampaignTimeMS(row["endAt"]); ok && endMS <= nowMS {
		return false
	}

	for _, kw := range []string{"每日", "每天", "daily", "every day"} {
		if strings.Contains(title, kw) {
			return true
		}
	}
	startMS, okS := parseCampaignTimeMS(row["startAt"])
	endMS, okE := parseCampaignTimeMS(row["endAt"])
	valMap := asMap(benefit["validity"])
	return okS && okE && startMS < endMS && (endMS-startMS) <= 24*3600*1000 &&
		asFloat(benefit["amount"]) == 100 && valMap != nil && asFloat(valMap["days"]) == 30
}

func pickDailyCampaignRow(rows []map[string]any, nowMS int64) (target map[string]any, alreadyClaimed bool) {
	var claimedCandidate map[string]any
	for _, row := range rows {
		if !isDailyCreditsCampaign(row, nowMS) {
			continue
		}
		st, _ := row["claimStatus"].(string)
		switch strings.ToUpper(strings.TrimSpace(st)) {
		case "CLAIMABLE":
			return row, false
		case "CLAIMED":
			if claimedCandidate == nil {
				claimedCandidate = row
			}
		}
	}
	return claimedCandidate, claimedCandidate != nil
}

func baseSashHeaders(bearer string) map[string]string {
	return map[string]string{
		"Authorization":   "Bearer " + bearer,
		"Cosy-ClientType": qoderSashClientType,
		"Accept":          "application/json",
		"Accept-Language": "zh-CN",
		"User-Agent":      "Qoder",
	}
}

func minimalSashHeaders(bearer string) map[string]string {
	return map[string]string{
		"Authorization":   "Bearer " + bearer,
		"Cosy-ClientType": qoderSashClientType,
		"Content-Type":    "application/json",
		"User-Agent":      "Qoder",
	}
}

func cleanASCIIHostname(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if h, err := os.Hostname(); err == nil {
			raw = strings.TrimSpace(h)
		}
	}
	if raw == "" {
		return ""
	}
	var b strings.Builder
	allASCII := true
	for _, r := range raw {
		if r >= 0x21 && r <= 0x7e || r == ' ' {
			b.WriteRune(r)
		} else {
			allASCII = false
			b.WriteByte('-')
		}
	}
	if allASCII {
		if len(raw) > 90 {
			return raw[:90]
		}
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	sfx := hex.EncodeToString(sum[:4])
	cleaned := strings.Trim(b.String(), "- ")
	if cleaned == "" {
		return "host-" + sfx
	}
	if len(cleaned) > 80 {
		cleaned = cleaned[:80]
	}
	return cleaned + "-" + sfx
}

func (p *Plugin) resolveUMIDIdentity(doc credentialFile) (*umidRiskIdentity, string) {
	if doc.UMIDMachineToken != "" && doc.UMIDMachineCode != "" && doc.UMIDMachineType != "" {
		return &umidRiskIdentity{
			MachineToken: doc.UMIDMachineToken,
			MachineCode:  doc.UMIDMachineCode,
			MachineType:  doc.UMIDMachineType,
		}, ""
	}

	cfg := p.Config()
	region := NormalizeRegion(doc.Region)
	cacheKey := region + ":" + doc.UID

	umidMu.Lock()
	if cached, ok := umidMemCache[cacheKey]; ok && time.Since(cached.FetchedAt) < umidCacheTTL {
		umidMu.Unlock()
		return &cached, ""
	}
	umidMu.Unlock()

	binPath, envCode := p.findOrExtractUMIDBinary(region, cfg)
	if binPath == "" {
		return nil, "未找到官方 UMID (runtime-info) 组件"
	}

	ctx, cancel := context.WithTimeout(p.ctx, 20*time.Second)
	defer cancel()
	args := []string{fmt.Sprintf("%d", envCode)}
	var stdin io.Reader
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		args = append(args, "--account-stdin")
		b, _ := json.Marshal(map[string]string{"account": doc.UID})
		stdin = bytes.NewReader(append(b, '\n'))
	}
	cmd := exec.CommandContext(ctx, binPath, args...)
	cmd.Stdin = stdin
	out, err := cmd.Output()
	if err != nil {
		return nil, "调用 runtime-info 生成 UMID 失败: " + err.Error()
	}
	firstLine := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	var parsed struct {
		MachineToken string `json:"machineToken"`
		MachineCode  string `json:"machineCode"`
		MachineType  string `json:"machineType"`
	}
	if json.Unmarshal([]byte(firstLine), &parsed) != nil ||
		parsed.MachineToken == "" || parsed.MachineCode == "" || parsed.MachineType == "" {
		return nil, "runtime-info 返回字段不完整"
	}

	id := umidRiskIdentity{
		MachineToken: strings.TrimSpace(parsed.MachineToken),
		MachineCode:  strings.TrimSpace(parsed.MachineCode),
		MachineType:  strings.TrimSpace(parsed.MachineType),
		FetchedAt:    time.Now(),
	}
	umidMu.Lock()
	umidMemCache[cacheKey] = id
	umidMu.Unlock()
	return &id, ""
}

func (p *Plugin) findOrExtractUMIDBinary(region string, cfg PluginConfig) (path string, envCode int) {
	exeName := "runtime-info"
	if runtime.GOOS == "windows" {
		exeName = "runtime-info.exe"
	}
	appEnv := 0
	cliEnv := 0
	if region == RegionGlobal {
		appEnv = 3
		cliEnv = 4
	}

	if cfg.UMIDPath != "" {
		if st, err := os.Stat(cfg.UMIDPath); err == nil && !st.IsDir() {
			return cfg.UMIDPath, appEnv
		}
	}

	// Check local Qoder CN / Qoder installations and CLI cache
	home, _ := os.UserHomeDir()
	var appCandidates []string
	var cliCandidates []string
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		folder := "Qoder CN"
		dotDir := ".qoder-cn"
		if region == RegionGlobal {
			folder = "Qoder"
			dotDir = ".qoder"
		}
		if localApp != "" {
			appCandidates = append(appCandidates, filepath.Join(localApp, "Programs", folder, "resources", "umid", exeName))
		}
		if home != "" {
			matches, _ := filepath.Glob(filepath.Join(home, dotDir, ".bin", "umid-*", exeName))
			cliCandidates = append(cliCandidates, matches...)
		}
	} else if runtime.GOOS == "darwin" {
		appName := "Qoder CN.app"
		dotDir := ".qoder-cn"
		if region == RegionGlobal {
			appName = "Qoder.app"
			dotDir = ".qoder"
		}
		appCandidates = append(appCandidates, filepath.Join("/Applications", appName, "Contents", "Resources", "umid", exeName))
		if home != "" {
			appCandidates = append(appCandidates, filepath.Join(home, "Applications", appName, "Contents", "Resources", "umid", exeName))
			matches, _ := filepath.Glob(filepath.Join(home, dotDir, ".bin", "umid-*", exeName))
			cliCandidates = append(cliCandidates, matches...)
		}
	} else {
		dotDir := ".qoder-cn"
		if region == RegionGlobal {
			dotDir = ".qoder"
			appCandidates = append(appCandidates, "/opt/Qoder/resources/umid/runtime-info", "/opt/qoder/resources/umid/runtime-info")
		} else {
			appCandidates = append(appCandidates, "/opt/Qoder CN/resources/umid/runtime-info", "/opt/qoder-cn/resources/umid/runtime-info", "/opt/Qoder-CN/resources/umid/runtime-info")
		}
		if home != "" {
			matches, _ := filepath.Glob(filepath.Join(home, dotDir, ".bin", "umid-*", exeName))
			cliCandidates = append(cliCandidates, matches...)
		}
	}

	for _, c := range appCandidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, appEnv
		}
	}
	for _, c := range cliCandidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, cliEnv
		}
	}

	extractedPath := filepath.Join(p.resolveOAuthDir(), ".qoder-umid", region, exeName)
	if st, err := os.Stat(extractedPath); err == nil && !st.IsDir() {
		return extractedPath, cliEnv
	}

	if runtime.GOOS == "linux" && cfg.UMIDAutoDownload {
		if err := extractLinuxUMIDFromOfficialNPM(region, extractedPath); err == nil {
			return extractedPath, cliEnv
		}
	}
	return "", cliEnv
}

func extractLinuxUMIDFromOfficialNPM(region, destPath string) error {
	var wantMachine uint16
	switch runtime.GOARCH {
	case "amd64":
		wantMachine = 62 // EM_X86_64
	case "arm64":
		wantMachine = 183 // EM_AARCH64
	default:
		return errors.New("unsupported linux arch for UMID")
	}

	pkgEscaped := "@qodercn-ai%2fqoderclicn"
	if region == RegionGlobal {
		pkgEscaped = "@qoder-ai%2fqodercli"
	}
	dlClient := &http.Client{Timeout: 120 * time.Second}

	fetchMeta := func(regBase string) (tarball string, integrity string, err error) {
		resp, err := dlClient.Get(regBase + "/" + pkgEscaped + "/latest")
		if err != nil {
			return "", "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		var meta struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			return "", "", err
		}
		if meta.Dist.Tarball == "" || !strings.HasPrefix(meta.Dist.Integrity, "sha512-") {
			return "", "", errors.New("missing tarball or sha512 integrity")
		}
		return meta.Dist.Tarball, strings.TrimPrefix(meta.Dist.Integrity, "sha512-"), nil
	}

	authTarball, authSHA512, err := fetchMeta("https://registry.npmjs.org")
	tarballURL := authTarball
	expectedSHA512 := authSHA512
	if err != nil {
		tarballURL, expectedSHA512, err = fetchMeta("https://registry.npmmirror.com")
		if err != nil {
			return err
		}
	}

	resp, err := dlClient.Get(tarballURL)
	if err != nil {
		return err
	}
	tgzBytes, err := io.ReadAll(io.LimitReader(resp.Body, 120<<20))
	resp.Body.Close()
	if err != nil {
		return err
	}

	sum := sha512.Sum512(tgzBytes)
	if base64.StdEncoding.EncodeToString(sum[:]) != expectedSHA512 {
		return errors.New("npm tarball SHA-512 integrity mismatch")
	}

	gz, err := gzip.NewReader(bytes.NewReader(tgzBytes))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	var bundle string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Name == "package/bundle/qoder-worker-runtime.mjs" || hdr.Name == "package/bundle/qodercli.js" {
			b, err := io.ReadAll(io.LimitReader(tr, 80<<20))
			if err == nil && len(b) > 0 {
				bundle = string(b)
				break
			}
		}
	}
	if bundle == "" {
		return errors.New("worker bundle not found in official CLI package")
	}

	const elfB64Prefix = `"f0VMRgIB`
	pos := 0
	for {
		idx := strings.Index(bundle[pos:], elfB64Prefix)
		if idx < 0 {
			return errors.New("embedded ELF runtime-info not found for architecture")
		}
		start := pos + idx + 1
		endRel := strings.IndexByte(bundle[start:], '"')
		if endRel < 0 {
			return errors.New("unterminated ELF base64 literal")
		}
		encoded := bundle[start : start+endRel]
		pos = start + endRel + 1

		headLen := 128
		if len(encoded) < headLen {
			continue
		}
		head, err := base64.StdEncoding.DecodeString(encoded[:headLen])
		if err != nil || len(head) < 20 {
			continue
		}
		if binary.LittleEndian.Uint16(head[18:20]) == wantMachine {
			elfBytes, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				return err
			}
			tmp := destPath + ".tmp"
			if err := os.WriteFile(tmp, elfBytes, 0o755); err != nil {
				return err
			}
			return os.Rename(tmp, destPath)
		}
	}
}

func (p *Plugin) checkinSingleAccount(doc credentialFile, hostCallbackID string) (CheckinAccountResult, credentialFile) {
	cfg := p.Config()
	doc.ensureDefaults(cfg)
	reg := GetRegionConfig(doc.Region)
	loc := loadCheckinLocation(cfg.CheckinTimezone)
	nowLocal := time.Now().In(loc)

	res := CheckinAccountResult{
		AccountID: doc.AccountID,
		Label:     doc.DisplayName,
		Region:    doc.Region,
		At:        nowLocal.Format("2006-01-02 15:04:05"),
	}

	recordAndReturn := func(status, msg string, delta float64, after float64) (CheckinAccountResult, credentialFile) {
		res.Status = status
		res.Message = msg
		res.Delta = delta
		res.After = after
		doc.LastCheckinDate = nowLocal.Format("2006-01-02")
		doc.LastCheckinAt = res.At
		doc.LastCheckinStatus = status
		doc.LastCheckinMessage = msg
		if delta > 0 {
			doc.LastCheckinDelta = delta
		}
		return res, doc
	}

	token := doc.usageToken()
	if token == "" {
		return recordAndReturn("error", "账号缺少可用 token，请重新登录", 0, 0)
	}

	// For Global region, fetch top-level UID without risk headers first if UID is empty.
	if doc.Region == RegionGlobal && doc.UID == "" {
		reqU, errU := http.NewRequestWithContext(p.ctx, http.MethodGet, reg.OpenAPIBaseURL+campaignsPath, nil)
		if errU == nil {
			for k, v := range baseSashHeaders(token) {
				reqU.Header.Set(k, v)
			}
			if respU, errDo := httpClient.Do(reqU); errDo == nil {
				rawU, _ := io.ReadAll(io.LimitReader(respU.Body, 512*1024))
				respU.Body.Close()
				if u := extractCampaignTopUID(rawU); u != "" {
					doc.UID = u
				}
			}
		}
	}

	riskID, riskNote := p.resolveUMIDIdentity(doc)
	buildRiskHeaders := func(bearer string) map[string]string {
		h := baseSashHeaders(bearer)
		h["Cosy-Version"] = CurrentCosyVersion(cfg.CosyVersion)
		h["Cosy-MachineOS"] = sashMachineOS()
		h["Cosy-MachineId"] = strings.ReplaceAll(doc.MachineID, "-", "")
		if hn := cleanASCIIHostname(doc.MachineHostname); hn != "" {
			h["Cosy-MachineHostname"] = hn
		}
		if riskID != nil {
			h["Cosy-MachineToken"] = riskID.MachineToken
			h["Cosy-MachineCode"] = riskID.MachineCode
			h["Cosy-MachineType"] = riskID.MachineType
		}
		return h
	}

	fetchCampaignList := func(bearer string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(p.ctx, http.MethodGet, reg.OpenAPIBaseURL+campaignsPath, nil)
		if err != nil {
			return 0, nil, err
		}
		for k, v := range buildRiskHeaders(bearer) {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()

		// CN fallback: if full headers returned HTTP 200 empty campaign list, retry once with minimal headers.
		if doc.Region == RegionCN && resp.StatusCode == http.StatusOK && len(extractCampaignRows(raw)) == 0 {
			reqMin, errM := http.NewRequestWithContext(p.ctx, http.MethodGet, reg.OpenAPIBaseURL+campaignsPath, nil)
			if errM == nil {
				for k, v := range minimalSashHeaders(bearer) {
					reqMin.Header.Set(k, v)
				}
				if respM, errDo := httpClient.Do(reqMin); errDo == nil {
					rawM, _ := io.ReadAll(io.LimitReader(respM.Body, 1<<20))
					respM.Body.Close()
					if respM.StatusCode == http.StatusOK && len(extractCampaignRows(rawM)) > 0 {
						return respM.StatusCode, rawM, nil
					}
				}
			}
		}
		return resp.StatusCode, raw, nil
	}

	status, rawList, err := fetchCampaignList(token)
	if err != nil {
		return recordAndReturn("error", "请求签到活动列表失败: "+err.Error(), 0, 0)
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden || strings.Contains(string(rawList), `"105"`) {
		if renewed, errR := p.renewAccountCredential(doc, hostCallbackID, !doc.DeviceChat); errR == nil {
			doc = renewed
			token = doc.usageToken()
			status, rawList, err = fetchCampaignList(token)
			if err != nil {
				return recordAndReturn("error", "续期后请求活动列表失败: "+err.Error(), 0, 0)
			}
		}
	}
	if status != http.StatusOK {
		return recordAndReturn("error", fmt.Sprintf("查询签到活动返回 HTTP %d: %s", status, truncate(string(rawList), 140)), 0, 0)
	}

	rows := extractCampaignRows(rawList)
	target, already := pickDailyCampaignRow(rows, time.Now().UnixMilli())
	if target == nil {
		if already {
			return recordAndReturn("already", "今日积分已领取", 0, 0)
		}
		nowCST := time.Now().In(loadCheckinLocation("Asia/Shanghai"))
		if nowCST.Hour() < 10 {
			return recordAndReturn("pending_window", "早间预检无待领旧实例；Qoder 每日新积分窗口将在 10:00 (UTC+8) 开启，已自动预约 10:05 补签", 0, 0)
		}
		if riskNote != "" {
			return recordAndReturn("unissued", "未发现每日签到项（"+riskNote+"；或账号为免费版无每日领积分资格）", 0, 0)
		}
		return recordAndReturn("unissued", "上游未下发每日积分活动（仅 Pro 试用 / Lite / Pro 等订阅账号发放，或今日已在客户端领取）", 0, 0)
	}

	campaignID, _ := target["campaignId"].(string)
	campaignID = strings.TrimSpace(campaignID)
	if campaignID == "" {
		return recordAndReturn("error", "活动条目缺少 campaignId", 0, 0)
	}

	beforeQ, _, beforeErr := p.fetchAccountQuota(doc, hostCallbackID)

	claimURL := fmt.Sprintf("%s%s/%s/claim", reg.OpenAPIBaseURL, campaignsPath, campaignID)
	var claimBody io.Reader
	var claimHeaders map[string]string
	if doc.Region == RegionGlobal {
		claimBody = strings.NewReader("{}")
		claimHeaders = buildRiskHeaders(token)
		claimHeaders["Content-Type"] = "application/json"
	} else {
		// Qoder CN requires minimal headers + empty body to avoid 503 risk rejection.
		claimBody = nil
		claimHeaders = minimalSashHeaders(token)
	}

	claimReq, err := http.NewRequestWithContext(p.ctx, http.MethodPost, claimURL, claimBody)
	if err != nil {
		return recordAndReturn("error", err.Error(), 0, 0)
	}
	for k, v := range claimHeaders {
		claimReq.Header.Set(k, v)
	}
	claimResp, err := httpClient.Do(claimReq)
	if err != nil {
		return recordAndReturn("error", "提交领取请求失败: "+err.Error(), 0, 0)
	}
	claimRaw, _ := io.ReadAll(io.LimitReader(claimResp.Body, 1<<20))
	claimResp.Body.Close()

	verdict, msg := parseClaimVerdict(claimResp.StatusCode, claimRaw)
	switch verdict {
	case "already":
		after := beforeQ.TotalRemaining
		return recordAndReturn("already", "今日积分已领取", 0, after)
	case "blocked":
		return recordAndReturn("blocked", msg, 0, beforeQ.TotalRemaining)
	case "claimed":
		time.Sleep(1500 * time.Millisecond)
		afterQ, _, afterErr := p.fetchAccountQuota(doc, hostCallbackID)
		if beforeErr == nil && afterErr == nil {
			delta := round2(afterQ.TotalRemaining - beforeQ.TotalRemaining)
			if delta > 0 {
				return recordAndReturn("claimed", fmt.Sprintf("签到成功！到账 +%.0f Credits（%.2f → %.2f）", delta, beforeQ.TotalRemaining, afterQ.TotalRemaining), delta, afterQ.TotalRemaining)
			}
			return recordAndReturn("claimed", fmt.Sprintf("签到已受理（当前余额 %.2f Credits）", afterQ.TotalRemaining), 0, afterQ.TotalRemaining)
		}
		return recordAndReturn("claimed", "签到成功："+msg, 100, 0)
	default:
		return recordAndReturn("error", "领取失败："+msg, 0, beforeQ.TotalRemaining)
	}
}

func parseClaimVerdict(httpStatus int, raw []byte) (verdict string, message string) {
	var top map[string]any
	_ = json.Unmarshal(raw, &top)
	body := asMap(top["data"])
	if body == nil {
		body = top
	}
	if body == nil {
		body = map[string]any{}
	}
	getStr := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := body[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
			if top != nil {
				if s, ok := top[k].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	status := strings.ToUpper(getStr("status"))
	failure := strings.ToUpper(getStr("failureCode", "errorCode"))
	result := strings.ToUpper(getStr("result"))
	msg := getStr("message", "msg")
	replayed := body["replayed"] == true || (top != nil && top["replayed"] == true)

	if strings.Contains(result, "ALREADY") || strings.Contains(result, "REPLAYED") {
		return "already", "今日活动已领取"
	}
	if httpStatus == http.StatusConflict {
		if strings.Contains(failure, "ALREADY") || strings.Contains(failure, "REPLAYED") || replayed {
			return "already", "今日活动已领取"
		}
		return "error", firstNonEmpty(msg, "HTTP 409 "+failure)
	}
	if status == "CLAIMED" || status == "GRANTED" || status == "SUCCESS" {
		if replayed {
			return "already", "今日活动已领取"
		}
		return "claimed", firstNonEmpty(msg, "领取成功")
	}
	if status == "BLOCKED" || failure == "SAME_PERSON_ALREADY_CLAIMED" {
		return "blocked", "同设备限领（SAME_PERSON_ALREADY_CLAIMED）：同一台服务器 UMID 每天仅允许 1 个账号领取，其余账号请在本地客户端/手机端或独立实例签到"
	}
	switch failure {
	case "REDEMPTION_CODE_OUT_OF_STOCK":
		return "error", "今日官方积分名额已发完"
	case "CAMPAIGN_NOT_ACTIVE":
		return "error", "活动尚未开放或已结束"
	case "RISK_BLOCKED":
		return "error", "设备风控未通过 (RISK_BLOCKED)"
	}
	return "error", firstNonEmpty(msg, fmt.Sprintf("HTTP %d", httpStatus))
}
