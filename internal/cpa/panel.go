package cpa

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginabi"
	"github.com/baize7815/cpa-plugin-qoder-oauth/internal/pluginapi"
)

func (p *Plugin) handleManagementRegister(_ []byte) (any, error) {
	return pluginapi.ManagementRegistrationResponse{
		Routes: []pluginapi.ManagementRoute{
			{Method: http.MethodGet, Path: "/v0/management/qoder/api/state", Description: "Qoder multi-account quota, models, and daily check-in state"},
			{Method: http.MethodPost, Path: "/v0/management/qoder/api/login-start", Description: "Start Qoder cloud PKCE device login"},
			{Method: http.MethodPost, Path: "/v0/management/qoder/api/login-poll", Description: "Poll Qoder cloud PKCE device login"},
			{Method: http.MethodPost, Path: "/v0/management/qoder/api/import", Description: "Import Qoder PAT (pt-...) or token (dt-...|drt-...)"},
			{Method: http.MethodPost, Path: "/v0/management/qoder/api/checkin", Description: "Trigger Qoder daily Credits check-in immediately"},
		},
		Resources: []pluginapi.ResourceRoute{
			{Path: "/panel", Menu: "Qoder", Description: "Qoder 多账号轮询、云端扫码/网页登录与定时签到领积分面板"},
			{Path: "/icon.png", Description: "Qoder icon"},
		},
	}, nil
}

func (p *Plugin) handleManagementHandle(raw []byte) (any, error) {
	var req struct {
		pluginapi.ManagementRequest
		HostCallbackID string `json:"host_callback_id,omitempty"`
	}
	_ = json.Unmarshal(raw, &req)
	path := strings.ToLower(req.Path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}

	if strings.HasPrefix(path, "/v0/management/qoder/api/") {
		switch {
		case strings.HasSuffix(path, "/api/state") && req.Method == http.MethodGet:
			return p.handlePanelState(req.HostCallbackID)
		case strings.HasSuffix(path, "/api/login-start") && req.Method == http.MethodPost:
			return p.handlePanelLoginStart(req.Body)
		case strings.HasSuffix(path, "/api/login-poll") && req.Method == http.MethodPost:
			return p.handlePanelLoginPoll(req.Body, req.HostCallbackID)
		case strings.HasSuffix(path, "/api/import") && req.Method == http.MethodPost:
			return p.handlePanelImport(req.Body, req.HostCallbackID)
		case strings.HasSuffix(path, "/api/checkin") && req.Method == http.MethodPost:
			return p.handlePanelCheckin(req.Body, req.HostCallbackID)
		default:
			return jsonMgmtResponse(http.StatusNotFound, map[string]any{"error": "not found"}), nil
		}
	}

	if strings.HasSuffix(path, "/icon.png") {
		h := http.Header{}
		h.Set("Content-Type", "image/png")
		h.Set("Cache-Control", "public, max-age=3600")
		return pluginapi.ManagementResponse{StatusCode: http.StatusOK, Headers: h, Body: iconBytes()}, nil
	}

	h := http.Header{}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	return pluginapi.ManagementResponse{StatusCode: http.StatusOK, Headers: h, Body: []byte(panelHTML)}, nil
}

func jsonMgmtResponse(status int, v any) pluginapi.ManagementResponse {
	b, _ := json.Marshal(v)
	h := http.Header{}
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	return pluginapi.ManagementResponse{StatusCode: status, Headers: h, Body: b}
}

func (p *Plugin) listStoredCredentials(hostCallbackID string) []credentialFile {
	cfg := p.Config()
	var out []credentialFile
	seen := map[string]bool{}

	if hostCallbackID != "" {
		listReq := map[string]any{"host_callback_id": hostCallbackID}
		if rawResp, err := p.callHost(pluginabi.MethodHostAuthList, listReq); err == nil {
			type hostAuthEntry struct {
				AuthIndex string `json:"auth_index"`
				ID        string `json:"id"`
				Name      string `json:"name"`
				FileName  string `json:"file_name"`
				Path      string `json:"path"`
				Provider  string `json:"provider"`
				Type      string `json:"type"`
				Disabled  bool   `json:"disabled"`
			}
			var env struct {
				OK     bool `json:"ok"`
				Result struct {
					Files []hostAuthEntry `json:"files"`
					Auths []hostAuthEntry `json:"auths"`
				} `json:"result"`
			}
			if json.Unmarshal(rawResp, &env) == nil && env.OK {
				entries := append(env.Result.Files, env.Result.Auths...)
				for _, item := range entries {
					if item.Path != "" {
						p.rememberHostAuthDir(filepath.Dir(item.Path))
					}
					fileName := firstNonEmpty(item.Name, item.FileName, filepath.Base(item.Path))
					if !strings.EqualFold(item.Provider, ProviderID) &&
						!strings.EqualFold(item.Type, ProviderID) &&
						!strings.HasPrefix(strings.ToLower(fileName), ProviderID+"-") {
						continue
					}
					var rawDoc json.RawMessage
					if strings.TrimSpace(item.AuthIndex) != "" {
						getReq := map[string]any{
							"auth_index":       strings.TrimSpace(item.AuthIndex),
							"host_callback_id": hostCallbackID,
						}
						if rawGet, errGet := p.callHost(pluginabi.MethodHostAuthGet, getReq); errGet == nil {
							var getEnv struct {
								OK     bool `json:"ok"`
								Result struct {
									JSON json.RawMessage `json:"json"`
								} `json:"result"`
							}
							if json.Unmarshal(rawGet, &getEnv) == nil && getEnv.OK {
								rawDoc = getEnv.Result.JSON
							}
						}
					}
					if len(rawDoc) == 0 && strings.TrimSpace(item.Path) != "" {
						if b, errRead := os.ReadFile(item.Path); errRead == nil {
							rawDoc = b
						}
					}
					if len(rawDoc) > 0 {
						var doc credentialFile
						if json.Unmarshal(rawDoc, &doc) == nil {
							doc.Disabled = doc.Disabled || item.Disabled
							if doc.AccountID == "" && fileName != "" {
								doc.AccountID = strings.TrimSuffix(fileName, ".json")
							}
							doc.ensureDefaults(cfg)
							key := firstNonEmpty(doc.AccountID, fileName, item.AuthIndex, item.ID)
							if !seen[key] {
								seen[key] = true
								out = append(out, doc)
							}
						}
					}
				}
			}
		}
	}

	dir := p.resolveOAuthDir()
	files, _ := filepath.Glob(filepath.Join(dir, "qoder-*.json"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var doc credentialFile
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		base := strings.TrimSuffix(filepath.Base(f), ".json")
		if doc.AccountID == "" {
			doc.AccountID = base
		}
		doc.ensureDefaults(cfg)
		if !seen[doc.AccountID] && !seen[filepath.Base(f)] {
			seen[doc.AccountID] = true
			out = append(out, doc)
		}
	}
	return out
}

type panelAccountView struct {
	AccountID      string  `json:"account_id"`
	Name           string  `json:"name"`
	Email          string  `json:"email,omitempty"`
	Region         string  `json:"region"`
	AuthKind       string  `json:"auth_kind"`
	Disabled       bool    `json:"disabled"`
	Plan           string  `json:"plan"`
	UserRemaining  float64 `json:"user_remaining"`
	AddOnRemaining float64 `json:"addon_remaining"`
	TotalRemaining float64 `json:"total_remaining"`
	ExpiresAt      string  `json:"expires_at,omitempty"`
	CheckinStatus  string  `json:"checkin_status,omitempty"`
	CheckinMessage string  `json:"checkin_message,omitempty"`
	CheckinAt      string  `json:"checkin_at,omitempty"`
	QuotaError     string  `json:"quota_error,omitempty"`
}

func (p *Plugin) handlePanelState(hostCallbackID string) (any, error) {
	cfg := p.Config()
	docs := p.listStoredCredentials(hostCallbackID)
	views := make([]panelAccountView, 0, len(docs))
	var poolTotal float64
	var activeCount int
	var modelNames []string

	for i, doc := range docs {
		if !doc.Disabled {
			activeCount++
		}
		v := panelAccountView{
			AccountID:      doc.AccountID,
			Name:           firstNonEmpty(doc.DisplayName, doc.Label, doc.UserName, doc.AccountID),
			Email:          doc.Email,
			Region:         doc.Region,
			AuthKind:       doc.AuthKind,
			Disabled:       doc.Disabled,
			CheckinStatus:  doc.LastCheckinStatus,
			CheckinMessage: doc.LastCheckinMessage,
			CheckinAt:      doc.LastCheckinAt,
		}
		if q, _, err := p.fetchAccountQuota(doc, hostCallbackID); err == nil {
			v.Plan = q.PlanName
			v.UserRemaining = q.UserRemaining
			v.AddOnRemaining = q.AddOnRemaining
			v.TotalRemaining = q.TotalRemaining
			v.ExpiresAt = q.ExpiresAtISO
			if !doc.Disabled {
				poolTotal += q.TotalRemaining
			}
		} else {
			v.QuotaError = err.Error()
		}
		if i == 0 || len(modelNames) == 0 {
			if specs, errM := p.getOrFetchAccountModels(doc); errM == nil {
				for _, m := range specsToModelInfos(specs, cfg.ModelPrefix) {
					modelNames = append(modelNames, m.ID)
				}
			}
		}
		views = append(views, v)
	}
	if len(modelNames) == 0 {
		for _, m := range specsToModelInfos(seedSpecsForRegion(cfg.Region), cfg.ModelPrefix) {
			modelNames = append(modelNames, m.ID)
		}
	}

	nextRun, lastRun, _ := p.GetCheckinStatusSnapshot()
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"version":         Version,
		"default_region":  cfg.Region,
		"model_prefix":    cfg.ModelPrefix,
		"accounts":        views,
		"active_accounts": activeCount,
		"pool_credits":    round2(poolTotal),
		"models":          modelNames,
		"checkin": map[string]any{
			"enabled":   cfg.CheckinEnabled,
			"time":      cfg.CheckinTime,
			"timezone":  cfg.CheckinTimezone,
			"next_run":  nextRun,
			"last_run":  lastRun,
		},
	}), nil
}

func (p *Plugin) handlePanelLoginStart(body []byte) (any, error) {
	var in struct {
		Region string `json:"region"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &in)
	}
	st := p.startDeviceLogin(in.Region)
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"url":        st.loginURL,
		"state":      st.nonce,
		"region":     st.region,
		"machine_id": st.machineID,
	}), nil
}

func (p *Plugin) handlePanelLoginPoll(body []byte, hostCallbackID string) (any, error) {
	var in struct {
		State string `json:"state"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &in)
	}
	pollResp, doc := p.pollDeviceLoginState(in.State)
	if pollResp.Status == pluginapi.AuthLoginStatusSuccess && doc != nil {
		if err := p.persistUpdatedCredential(hostCallbackID, *doc); err != nil {
			return jsonMgmtResponse(http.StatusInternalServerError, map[string]any{
				"status":  "error",
				"message": "授权成功但保存凭据失败: " + err.Error(),
			}), nil
		}
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"status":  pollResp.Status,
		"message": pollResp.Message,
	}), nil
}

func (p *Plugin) handlePanelImport(body []byte, hostCallbackID string) (any, error) {
	var in struct {
		Raw    string `json:"raw"`
		Region string `json:"region"`
		Note   string `json:"note"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{"error": "请求 JSON 格式错误"}), nil
	}
	doc, err := p.buildCredentialFromImport(in.Raw, in.Region, in.Note)
	if err != nil {
		return jsonMgmtResponse(http.StatusBadRequest, map[string]any{"error": err.Error()}), nil
	}
	if err := p.persistUpdatedCredential(hostCallbackID, doc); err != nil {
		return jsonMgmtResponse(http.StatusInternalServerError, map[string]any{"error": "写入凭据失败: " + err.Error()}), nil
	}
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":         true,
		"account_id": doc.AccountID,
		"name":       doc.DisplayName,
		"region":     doc.Region,
	}), nil
}

func (p *Plugin) handlePanelCheckin(body []byte, hostCallbackID string) (any, error) {
	var in struct {
		AccountID string `json:"account_id"`
	}
	if len(body) > 0 {
		_ = json.Unmarshal(body, &in)
	}
	results := p.RunCheckinAll(hostCallbackID, strings.TrimSpace(in.AccountID))
	return jsonMgmtResponse(http.StatusOK, map[string]any{
		"ok":      true,
		"results": results,
	}), nil
}

const panelHTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Qoder OAuth · 多账号池与定时签到</title>
<style>
:root{--bg:#0a0e17;--card:#111827;--line:#233048;--text:#e6eefc;--muted:#8a96ad;--accent:#38bdf8;--ok:#34d399;--warn:#fbbf24;--err:#f87171}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(960px 420px at 15% -10%,rgba(56,189,248,.15),transparent 60%),var(--bg);color:var(--text);font:14px/1.55 "Segoe UI","Microsoft YaHei",system-ui}
.wrap{max-width:980px;margin:0 auto;padding:24px 18px 60px}
.top{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}
h1{font-size:20px;margin:0}
.badge{font-size:12px;padding:3px 9px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:14px}
.card{background:linear-gradient(180deg,#131b2e,#0e1422);border:1px solid var(--line);border-radius:14px;padding:14px 16px;margin-bottom:14px}
.label{font-size:12px;color:var(--muted)}.val{font-size:22px;font-weight:650;margin-top:4px}
input,select,textarea{background:#0b101b;border:1px solid var(--line);color:var(--text);border-radius:9px;padding:8px 10px;font:inherit}
button{background:#18243a;color:var(--text);border:1px solid var(--line);border-radius:9px;padding:8px 14px;cursor:pointer;font:inherit}
button.pri{background:#0369a1;border-color:#0284c7}button:hover{filter:brightness(1.12)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:9px 8px;border-bottom:1px solid #1b2538;vertical-align:top}
th{color:var(--muted);font-weight:500}
.muted{color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.err{color:var(--err)}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.tag{font-size:12px;background:#0d1320;border:1px solid var(--line);border-radius:7px;padding:3px 8px;font-family:ui-monospace,Consolas,monospace}
@media(max-width:760px){.grid{grid-template-columns:1fr 1fr}}
</style></head><body><div class="wrap">
<div class="top">
  <div><h1>Qoder OAuth 多账号池 & 每日签到</h1><div class="muted" style="font-size:12px">无需安装桌面端 · 云端浏览器授权自动取票 · 多账号自动轮询与容灾切号</div></div>
  <div style="display:flex;gap:8px;align-items:center">
    <span class="badge" id="ver">v0.1.1</span>
    <button onclick="loadState()">刷新数据</button>
    <button class="pri" onclick="triggerCheckin('')">立即签到全部账号</button>
  </div>
</div>

<div id="authBox" class="card" style="display:none">
  <div class="label">CPA 管理密钥（Management Key）</div>
  <div style="display:flex;gap:8px;margin-top:8px"><input id="mgmtKey" style="flex:1" type="password" placeholder="输入 CPA config.yaml 中的 remote-management.secret-key"><button id="connectBtn" class="pri" onclick="saveKey()">连接</button></div>
  <div id="authError" class="err" style="font-size:12px;margin-top:6px"></div>
</div>

<div class="grid">
  <div class="card" style="margin:0"><div class="label">在线轮询账号</div><div class="val" id="mAccounts">—</div></div>
  <div class="card" style="margin:0"><div class="label">账号池可用总 Credits</div><div class="val" id="mCredits">—</div></div>
  <div class="card" style="margin:0"><div class="label">已注册模型数</div><div class="val" id="mModels">—</div></div>
  <div class="card" style="margin:0"><div class="label">下次自动签到</div><div class="val" style="font-size:14px;margin-top:8px" id="mNextCheckin">—</div></div>
</div>

<div class="card" style="margin-top:14px">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
    <div><b>云端添加账号（扫码 / 网页登录，免回调端口）</b><div class="muted" style="font-size:12px">点击生成链接，在任意电脑/手机浏览器（多账号请开无痕窗口）登录确认，云端自动轮询落盘，不挤掉你本地电脑的 Qoder 客户端。</div></div>
    <div style="display:flex;gap:8px;align-items:center">
      <select id="loginRegion"><option value="cn">中国版 (qoder.com.cn)</option><option value="global">国际版 (qoder.com)</option></select>
      <button class="pri" onclick="startWebLogin()">+ 生成网页登录链接</button>
    </div>
  </div>
  <div id="loginBox" style="display:none;margin-top:12px;padding:12px;background:#0b101b;border:1px solid var(--line);border-radius:10px">
    <div style="font-size:13px">授权链接：<a id="loginLink" href="#" target="_blank" style="color:var(--accent);word-break:break-all"></a></div>
    <div id="loginStatus" class="warn" style="font-size:12px;margin-top:6px">正在等待浏览器完成授权…</div>
  </div>
  <details style="margin-top:10px">
    <summary class="muted" style="cursor:pointer;font-size:13px">或者：直接导入 Personal Access Token (pt-...) / Token (备注|dt-...|drt-...)</summary>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
      <select id="impRegion"><option value="cn">中国版 (CN)</option><option value="global">国际版 (Global)</option></select>
      <input id="impNote" placeholder="备注名称（可选）" style="width:160px">
      <input id="impRaw" placeholder="粘贴 pt-... 或 dt-...|drt-... 或完整 JSON" style="flex:1;min-width:240px">
      <button onclick="importToken()">导入保存</button>
    </div>
  </details>
</div>

<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
    <b>账号池明细 & 每日签到状态</b>
    <span class="muted" id="checkinHint" style="font-size:12px">提示：官方每日积分在 10:00 (UTC+8) 刷新；若配置 09:00 会做早间预检并在 10:05 自动补签新窗口</span>
  </div>
  <div style="overflow-x:auto">
    <table>
      <thead><tr><th>账号</th><th>地区/类型</th><th>套餐</th><th>套餐剩余</th><th>签到/加油包</th><th>总剩余</th><th>最近签到结果</th><th>操作</th></tr></thead>
      <tbody id="acctRows"><tr><td colspan="8" class="muted">加载中…</td></tr></tbody>
    </table>
  </div>
</div>

<div class="card">
  <b>可用模型列表</b>
  <div class="tags" id="modelTags"></div>
</div>
<div id="toast" class="muted" style="font-size:12px"></div>
</div>
<script>
const KEY_NAMES=['cli-proxy-auth','managementKey','management_key','management-key'];
let pollTimer=null;
let activeKey='';
function getKey(){
  if(activeKey)return activeKey;
  const saved=localStorage.getItem('cpa_qoder_key');
  if(saved)return saved;
  for(const n of KEY_NAMES){
    const v=localStorage.getItem(n)||sessionStorage.getItem(n);
    if(!v)continue;
    try{const o=JSON.parse(v);for(const k of ['managementKey','management_key','key','token','secret'])if(o&&o[k])return String(o[k]);}catch(e){}
    if(v.length<256)return v;
  }
  return '';
}
async function saveKey(){
  const v=document.getElementById('mgmtKey').value.trim();
  const error=document.getElementById('authError');
  const button=document.getElementById('connectBtn');
  if(!v){error.textContent='请输入 CPA 管理密钥';return;}
  activeKey=v;
  button.disabled=true;button.textContent='连接中…';error.textContent='';
  try{
    const d=await api('state');
    localStorage.setItem('cpa_qoder_key',v);
    document.getElementById('mgmtKey').value='';
    renderState(d);
    document.getElementById('toast').textContent='已连接 CPA';
  }catch(e){
    activeKey='';
    document.getElementById('authBox').style.display='block';
    error.textContent=e.message||'连接失败';
  }finally{
    button.disabled=false;button.textContent='连接';
  }
}
async function api(path,method='GET',body=null){
  const k=getKey();
  const headers={'Accept':'application/json'};
  if(k){headers['Authorization']='Bearer '+k;headers['X-Management-Key']=k;}
  if(body)headers['Content-Type']='application/json';
  const r=await fetch('/v0/management/qoder/api/'+path,{method,headers,body:body?JSON.stringify(body):null});
  if(r.status===401||r.status===403){document.getElementById('authBox').style.display='block';document.getElementById('authError').textContent='管理密钥无效或 CPA 未授权此请求';throw new Error('CPA 拒绝了管理密钥（HTTP '+r.status+'）');}
  if(!r.ok)throw new Error('CPA 请求失败（HTTP '+r.status+'）');
  const d=await r.json();
  if(d.error)throw new Error(typeof d.error==='string'?d.error:(d.error.message||'CPA 返回错误'));
  document.getElementById('authBox').style.display='none';
  return d;
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function loadState(){
  try{
    const d=await api('state');
    renderState(d);
    document.getElementById('toast').textContent='';
  }catch(e){document.getElementById('toast').textContent=e.message;}
}
function renderState(d){
    document.getElementById('ver').textContent='v'+(d.version||'0.1.1');
    document.getElementById('mAccounts').textContent=(d.active_accounts??0)+' / '+((d.accounts||[]).length);
    document.getElementById('mCredits').textContent=(d.pool_credits??0).toFixed(2);
    document.getElementById('mModels').textContent=(d.models||[]).length;
    document.getElementById('mNextCheckin').textContent=(d.checkin&&d.checkin.next_run)||'—';
    const rows=d.accounts||[];
    const tb=document.getElementById('acctRows');
    if(!rows.length){tb.innerHTML='<tr><td colspan="8" class="muted">暂无账号，请点击上方「生成网页登录链接」或导入 PAT</td></tr>';}
    else{
      tb.innerHTML=rows.map(a=>{
        const stCls=a.checkin_status==='claimed'||a.checkin_status==='already'?'ok':(a.checkin_status==='error'||a.checkin_status==='blocked'?'err':'muted');
        const ckTxt=a.checkin_message?(esc(a.checkin_message)+(a.checkin_at?' ('+esc(a.checkin_at)+')':'')):'未执行';
        const qErr=a.quota_error?'<div class="err" style="font-size:11px">'+esc(a.quota_error)+'</div>':'';
        return '<tr><td><b>'+esc(a.name)+'</b>'+(a.disabled?' <span class="err">[已停用]</span>':'')+'<div class="muted" style="font-size:11px">'+esc(a.account_id)+'</div></td>'
          +'<td>'+esc((a.region||'cn').toUpperCase())+' · '+esc(a.auth_kind||'oauth')+'</td>'
          +'<td>'+esc(a.plan||'—')+'</td>'
          +'<td>'+(a.user_remaining??0).toFixed(2)+'</td>'
          +'<td>'+(a.addon_remaining??0).toFixed(2)+'</td>'
          +'<td><b>'+(a.total_remaining??0).toFixed(2)+'</b>'+qErr+'</td>'
          +'<td class="'+stCls+'" style="max-width:260px;font-size:12px">'+ckTxt+'</td>'
          +'<td><button onclick="triggerCheckin(\''+esc(a.account_id)+'\')">签到</button></td></tr>';
      }).join('');
    }
    document.getElementById('modelTags').innerHTML=(d.models||[]).map(m=>'<span class="tag">'+esc(m)+'</span>').join('');
}
async function startWebLogin(){
  try{
    if(pollTimer){clearInterval(pollTimer);pollTimer=null;}
    const region=document.getElementById('loginRegion').value;
    const d=await api('login-start','POST',{region});
    const box=document.getElementById('loginBox');
    const link=document.getElementById('loginLink');
    const st=document.getElementById('loginStatus');
    box.style.display='block';
    link.href=d.url;link.textContent=d.url;
    window.open(d.url,'_blank');
    st.className='warn';st.textContent='已在浏览器打开登录页，请在网页中确认授权（云端每 2 秒自动检测）…';
    pollTimer=setInterval(async()=>{
      try{
        const p=await api('login-poll','POST',{state:d.state});
        if(p.status==='success'){
          clearInterval(pollTimer);pollTimer=null;
          st.className='ok';st.textContent='✅ '+p.message;
          loadState();
        }else if(p.status==='error'){
          clearInterval(pollTimer);pollTimer=null;
          st.className='err';st.textContent='❌ '+p.message;
        }else{
          st.textContent='⏳ '+(p.message||'等待浏览器确认…');
        }
      }catch(err){}
    },2200);
  }catch(e){alert(e.message);}
}
async function importToken(){
  const raw=document.getElementById('impRaw').value.trim();
  const region=document.getElementById('impRegion').value;
  const note=document.getElementById('impNote').value.trim();
  if(!raw)return alert('请输入要导入的 PAT 或 Token');
  const d=await api('import','POST',{raw,region,note});
  if(d.error)return alert(d.error);
  document.getElementById('impRaw').value='';
  loadState();
}
async function triggerCheckin(accountId){
  document.getElementById('toast').textContent='正在执行签到领积分，请稍候…';
  try{
    const d=await api('checkin','POST',{account_id:accountId});
    if(d.error)return alert(d.error);
    const lines=(d.results||[]).map(r=>r.label+': '+r.message);
    document.getElementById('toast').textContent=lines.join(' | ')||'签到执行完毕';
    loadState();
  }catch(e){alert(e.message);}
}
loadState();
</script></body></html>`
