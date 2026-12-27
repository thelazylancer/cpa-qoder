package qoder

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	sashUsagePath      = "/sash/api/v2/me/usage"
	legacyQuotaPath    = "/api/v2/quota/usage"
	campaignsPath      = "/sash/api/v1/me/campaigns"
	proEligibilityPath = "/sash/api/v1/me/pro-upgrade/eligibility"
	proClaimPath       = "/sash/api/v1/me/pro-upgrade/claim"
	quotaCacheTTL      = 60 * time.Second
	dailyRoundHour     = 10
)

var cstZone = time.FixedZone("CST", 8*3600)

// QuotaBucket captures a single Qoder credit pool (plan / addon / org package).
type QuotaBucket struct {
	Used      float64 `json:"used"`
	Total     float64 `json:"total"`
	Remaining float64 `json:"remaining"`
	ResetTime string  `json:"reset_time,omitempty"`
}

// QuotaSnapshot caches an account's latest quota breakdown.
type QuotaSnapshot struct {
	AccountKey      string       `json:"account_key"`
	Label           string       `json:"label"`
	Provider        string       `json:"provider"`
	PlanName        string       `json:"plan_name"`
	UserQuota       *QuotaBucket `json:"user_quota,omitempty"`
	AddonQuota      *QuotaBucket `json:"addon_quota,omitempty"`
	OrgPackage      *QuotaBucket `json:"org_package,omitempty"`
	RemainingTotal  float64      `json:"remaining_total"`
	IsQuotaExceeded bool         `json:"is_quota_exceeded"`
	ExpiresAt       int64        `json:"expires_at,omitempty"`
	FetchedAt       time.Time    `json:"fetched_at"`
}

func (s *Service) quotaBearerToken(callbackID string, cred ResolvedCredential) (string, error) {
	if strings.HasPrefix(cred.Token, "dt-") {
		return cred.Token, nil
	}
	if cs, err := s.ensureCosySession(callbackID, cred); err == nil && cs.Identity.SecurityOauthToken != "" {
		return cs.Identity.SecurityOauthToken, nil
	}
	return cred.Token, nil
}

func (s *Service) fetchQuotaSnapshot(callbackID string, cred ResolvedCredential, force bool) (QuotaSnapshot, error) {
	acctKey := cred.accountKey()
	now := s.now()
	if !force {
		s.mu.Lock()
		if snap, ok := s.quotas[acctKey]; ok && now.Sub(snap.FetchedAt) < quotaCacheTTL {
			s.mu.Unlock()
			return snap, nil
		}
		s.mu.Unlock()
	}

	bearer, err := s.quotaBearerToken(callbackID, cred)
	if err != nil {
		return QuotaSnapshot{}, err
	}
	h := http.Header{
		"Authorization": {"Bearer " + bearer},
		"Accept":        {"application/json"},
	}

	snap := QuotaSnapshot{
		AccountKey: acctKey,
		Label:      cred.Label,
		Provider:   cred.Provider,
		PlanName:   firstNonEmpty(cred.PlanName, "Free"),
		FetchedAt:  now,
	}

	// Primary source: /sash/api/v2/me/usage (with OpenAPI host fallback)
	got := false
	for _, base := range cred.Site.openAPICandidates() {
		if resp, err := s.doHTTP(callbackID, http.MethodGet, base+sashUsagePath, h, nil); err == nil && resp.StatusCode == http.StatusOK {
			var raw map[string]any
			if json.Unmarshal(resp.Body, &raw) == nil && raw != nil {
				if usage, ok := raw["qoderUsage"].(map[string]any); ok && usage != nil {
					snap.UserQuota = extractQuotaBucket(usage, "userQuota")
					snap.AddonQuota = extractQuotaBucket(usage, "addOnQuota")
					snap.OrgPackage = extractOrgPackage(usage)
					if snap.UserQuota != nil || snap.AddonQuota != nil || snap.OrgPackage != nil {
						got = true
						break
					}
				}
			}
		}
	}

	// Fallback source: /api/v2/quota/usage (with OpenAPI host fallback)
	if !got {
		var resp pluginapi.HTTPResponse
		var err error
		for _, base := range cred.Site.openAPICandidates() {
			resp, err = s.doHTTP(callbackID, http.MethodGet, base+legacyQuotaPath, h, nil)
			if err == nil && resp.StatusCode < 500 && !isRegionOrHostNotFound(resp.StatusCode, resp.Body) {
				break
			}
		}
		if err != nil {
			return QuotaSnapshot{}, err
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return QuotaSnapshot{}, fault("invalid_auth", fmt.Sprintf("cpa-qoder: quota rejected auth (HTTP %d)", resp.StatusCode), resp.StatusCode)
		}
		if resp.StatusCode != http.StatusOK {
			return QuotaSnapshot{}, fault("upstream_error", fmt.Sprintf("cpa-qoder: quota returned HTTP %d", resp.StatusCode), resp.StatusCode)
		}
		var raw map[string]any
		if json.Unmarshal(resp.Body, &raw) != nil || raw == nil {
			return QuotaSnapshot{}, fault("upstream_error", "cpa-qoder: malformed quota JSON", http.StatusBadGateway)
		}
		snap.IsQuotaExceeded = raw["isQuotaExceeded"] == true
		snap.ExpiresAt = normalizeQuotaExpirySec(int64(asFloat(raw["expiresAt"])))
		snap.UserQuota = extractQuotaBucket(raw, "userQuota")
		snap.AddonQuota = extractQuotaBucket(raw, "addOnQuota")
		snap.OrgPackage = extractOrgPackage(raw)
	}

	if p := s.fetchPlanName(callbackID, cred.Site, bearer); p != "" {
		snap.PlanName = p
	}
	for _, b := range []*QuotaBucket{snap.UserQuota, snap.AddonQuota, snap.OrgPackage} {
		if b != nil && b.Remaining > 0 {
			snap.RemainingTotal += b.Remaining
		}
	}
	snap.RemainingTotal = round2(snap.RemainingTotal)

	s.mu.Lock()
	s.quotas[acctKey] = snap
	s.mu.Unlock()
	return snap, nil
}

func (s *Service) invalidateQuotaCache(accountKey string) {
	key := strings.TrimSpace(accountKey)
	if key == "" {
		return
	}
	s.mu.Lock()
	delete(s.quotas, key)
	s.mu.Unlock()
}

func firstFloat(m map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		if v, exists := m[k]; exists {
			if f, ok := v.(float64); ok && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true
			}
		}
	}
	return 0, false
}

func extractQuotaBucket(data map[string]any, key string) *QuotaBucket {
	obj, ok := data[key].(map[string]any)
	if !ok || obj == nil {
		return nil
	}
	total, hasTotal := firstFloat(obj, "total", "cap", "capacity")
	rem, hasRem := firstFloat(obj, "remaining", "available", "left")
	used, hasUsed := firstFloat(obj, "used")
	if !hasUsed && hasTotal && hasRem {
		used = math.Max(0, total-rem)
	}
	if !hasRem && hasTotal && hasUsed {
		rem = math.Max(0, total-used)
	}
	return &QuotaBucket{
		Used:      round2(used),
		Total:     round2(total),
		Remaining: round2(rem),
		ResetTime: firstNonEmpty(asString(obj["resetTime"]), asString(obj["reset_time"])),
	}
}

func extractOrgPackage(data map[string]any) *QuotaBucket {
	if obj, ok := data["orgResourcePackage"].(map[string]any); ok && len(obj) > 0 {
		if avail, okAvail := obj["available"].(bool); okAvail && !avail {
			return nil
		}
		return extractQuotaBucket(data, "orgResourcePackage")
	}
	return nil
}

func normalizeQuotaExpirySec(raw int64) int64 {
	if raw <= 0 {
		return 0
	}
	if raw > 1e12 {
		raw /= 1000
	}
	const maxPlausible = 4102444800 // 2100-01-01
	if raw <= 0 || raw > maxPlausible {
		return 0
	}
	return raw
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

type quotaFamily struct {
	prefix string
	label  string
	group  string
	bucket *QuotaBucket
}

// orderedQuotaFamilies sorts buckets so the first usable balance leads CPA's header totals.
func orderedQuotaFamilies(snap QuotaSnapshot) []quotaFamily {
	all := []quotaFamily{
		{prefix: "user_quota", label: "Plan", group: "Plan Credits", bucket: snap.UserQuota},
		{prefix: "addon_quota", label: "Add-on", group: "Add-on Credits", bucket: snap.AddonQuota},
		{prefix: "org_quota", label: "Org", group: "Org Package", bucket: snap.OrgPackage},
	}
	taken := make([]bool, len(all))
	out := make([]quotaFamily, 0, len(all))
	addIf := func(pred func(quotaFamily) bool) {
		for i, f := range all {
			if taken[i] || f.bucket == nil || !pred(f) {
				continue
			}
			taken[i] = true
			out = append(out, f)
		}
	}
	addIf(func(f quotaFamily) bool { return f.bucket.Remaining > 0 })
	addIf(func(f quotaFamily) bool { return f.bucket.Total > 0 })
	addIf(func(f quotaFamily) bool { return true })
	return out
}

func (s *Service) fetchQuota(req pluginapi.QuotaFetchRequest, callbackID string) (pluginapi.QuotaFetchResponse, error) {
	cred, err := s.resolveCredential(req.StorageJSON, req.Provider)
	if err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}
	snap, err := s.fetchQuotaSnapshot(callbackID, cred, true)
	if err != nil {
		return pluginapi.QuotaFetchResponse{}, err
	}
	hasAny := func(b *QuotaBucket) bool {
		return b != nil && (b.Total != 0 || b.Remaining != 0 || b.Used != 0)
	}
	anyData := hasAny(snap.UserQuota) || hasAny(snap.AddonQuota) || hasAny(snap.OrgPackage)

	var groups []pluginapi.QuotaGroup
	var summary []pluginapi.QuotaMetric
	for _, f := range orderedQuotaFamilies(snap) {
		if anyData && !hasAny(f.bucket) {
			continue
		}
		frac := 0.0
		switch {
		case f.bucket.Total > 0:
			frac = math.Min(1, math.Max(0, f.bucket.Remaining/f.bucket.Total))
		case f.bucket.Remaining > 0:
			frac = 1
		}
		groups = append(groups, pluginapi.QuotaGroup{
			DisplayName: f.group,
			Buckets: []pluginapi.QuotaBucket{{
				Window:            "billing-cycle",
				RemainingFraction: round4(frac),
				ResetTime:         f.bucket.ResetTime,
				Description:       fmt.Sprintf("Used %.0f / Total %.0f, Remaining %.0f", f.bucket.Used, f.bucket.Total, f.bucket.Remaining),
			}},
		})
		summary = append(summary,
			pluginapi.QuotaMetric{Key: f.prefix + "_remaining", Label: f.label + " Remaining", Value: f.bucket.Remaining, Format: "number"},
			pluginapi.QuotaMetric{Key: f.prefix + "_total", Label: f.label + " Total", Value: f.bucket.Total, Format: "number"},
		)
	}
	return pluginapi.QuotaFetchResponse{
		Subscription: &pluginapi.QuotaSubscription{
			Plan:     snap.PlanName,
			TierName: snap.PlanName,
		},
		Summary: summary,
		Groups:  groups,
	}, nil
}

// ---------- Daily Check-in (UTC+8 10:00 round window) & Pro Upgrade ----------

// CheckinResult describes one account's daily campaign claim attempt.
type CheckinResult struct {
	AccountKey string `json:"account_key"`
	Label      string `json:"label"`
	Status     string `json:"status"` // claimed | already_claimed | window_not_open | window_missed | blocked | no_campaign | error
	Amount     int    `json:"amount,omitempty"`
	CampaignID string `json:"campaign_id,omitempty"`
	Message    string `json:"message"`
}

type qoderCampaign struct {
	CampaignID             string `json:"campaignId"`
	ActionType             string `json:"actionType"`
	ClaimStatus            string `json:"claimStatus"`
	StartAt                int64  `json:"startAt"`
	EndAt                  int64  `json:"endAt"`
	RequiredAchievementKey string `json:"requiredAchievementKey"`
	AchievementCompleted   bool   `json:"achievementCompleted"`
	UnavailableReason      string `json:"unavailableReason"`
	Benefit                *struct {
		Kind   string `json:"kind"`
		Amount int    `json:"amount"`
	} `json:"benefit"`
}

func campaignHeaders(bearer string, id MachineIdentity) http.Header {
	h := make(http.Header)
	h.Set("Authorization", "Bearer "+bearer)
	h.Set("Cosy-Clienttype", "10")
	h.Set("Cosy-Version", firstNonEmpty(id.Version, "0.6.12"))
	h.Set("Accept", "application/json")
	h.Set("Accept-Language", "zh-CN")
	h.Set("User-Agent", "Qoder")
	if id.Native() {
		h.Set("Cosy-Machinetoken", id.Token)
		h.Set("Cosy-Machinetype", id.Type)
		if id.Code != "" {
			h.Set("Cosy-Machinecode", id.Code)
		}
	}
	return h
}

func campaignTime(raw int64) time.Time {
	if raw <= 0 {
		return time.Time{}
	}
	if raw > 1e12 {
		return time.UnixMilli(raw).In(cstZone)
	}
	return time.Unix(raw, 0).In(cstZone)
}

func campaignCovers(c qoderCampaign, now time.Time) bool {
	if c.StartAt <= 0 {
		return true
	}
	st := campaignTime(c.StartAt)
	if now.Before(st) {
		return false
	}
	if c.EndAt > 0 {
		et := campaignTime(c.EndAt)
		return now.Before(et)
	}
	return true
}

func isTodayRoundWindow(c qoderCampaign, now time.Time) bool {
	if c.StartAt <= 0 {
		return true
	}
	st := campaignTime(c.StartAt)
	localNow := now.In(cstZone)
	return st.Year() == localNow.Year() && st.Month() == localNow.Month() && st.Day() == localNow.Day()
}

func (s *Service) checkinAccount(callbackID string, cred ResolvedCredential) CheckinResult {
	res := CheckinResult{
		AccountKey: cred.accountKey(),
		Label:      cred.Label,
		Status:     "error",
	}
	bearer, err := s.quotaBearerToken(callbackID, cred)
	if err != nil {
		res.Message = err.Error()
		return res
	}
	cfg := s.getConfig()
	id := cfg.resolveCampaignIdentity(cred)
	headers := campaignHeaders(bearer, id)

	var listResp pluginapi.HTTPResponse
	var activeBase string
	for _, base := range cred.Site.openAPICandidates() {
		listResp, err = s.doHTTP(callbackID, http.MethodGet, base+campaignsPath+"?forceRefresh=true", headers, nil)
		activeBase = base
		if err == nil && listResp.StatusCode < 500 && !isRegionOrHostNotFound(listResp.StatusCode, listResp.Body) {
			break
		}
	}
	if err != nil {
		res.Message = err.Error()
		return res
	}
	if listResp.StatusCode != http.StatusOK {
		res.Message = fmt.Sprintf("campaigns returned HTTP %d: %s", listResp.StatusCode, truncateMsg(string(listResp.Body), 180))
		return res
	}
	var payload struct {
		ShowCampaign *bool           `json:"showCampaign"`
		Campaigns    []qoderCampaign `json:"campaigns"`
	}
	if json.Unmarshal(listResp.Body, &payload) != nil {
		res.Message = "malformed campaigns JSON"
		return res
	}

	now := s.now().In(cstZone)
	var current, past, blocked *qoderCampaign
	for i := range payload.Campaigns {
		c := &payload.Campaigns[i]
		if c.ActionType != "CLAIM_BENEFIT" {
			continue
		}
		if c.ClaimStatus != "CLAIMED" && c.RequiredAchievementKey != "" && !c.AchievementCompleted {
			if blocked == nil {
				blocked = c
			}
			continue
		}
		if campaignCovers(*c, now) {
			if current == nil || c.ClaimStatus == "CLAIMABLE" {
				current = c
			}
		} else if past == nil {
			past = c
		}
	}

	if current != nil {
		res.CampaignID = current.CampaignID
		switch strings.ToUpper(current.ClaimStatus) {
		case "CLAIMABLE":
			if !isTodayRoundWindow(*current, now) {
				res.Status = "window_not_open"
				res.Message = fmt.Sprintf("新一轮签到窗口 %02d:00 (UTC+8) 开启", dailyRoundHour)
				return res
			}
			claimURL := activeBase + campaignsPath + "/" + current.CampaignID + "/claim"
			claimResp, cErr := s.doHTTP(callbackID, http.MethodPost, claimURL, headers, []byte("{}"))
			if cErr != nil {
				res.Message = cErr.Error()
				return res
			}
			var cr struct {
				Status       string `json:"status"`
				FailureCode  string `json:"failureCode"`
				ErrorCode    string `json:"errorCode"`
				ErrorMessage string `json:"errorMessage"`
				Benefit      *struct {
					Amount int `json:"amount"`
				} `json:"benefit"`
			}
			_ = json.Unmarshal(claimResp.Body, &cr)
			if strings.EqualFold(cr.FailureCode, "SAME_PERSON_ALREADY_CLAIMED") || strings.EqualFold(cr.ErrorCode, "SAME_PERSON_ALREADY_CLAIMED") {
				res.Status = "blocked"
				res.Message = "官方按自然人去重：SAME_PERSON_ALREADY_CLAIMED"
				return res
			}
			if claimResp.StatusCode >= 200 && claimResp.StatusCode < 300 && (strings.EqualFold(cr.Status, "CLAIMED") || cr.FailureCode == "") {
				res.Status = "claimed"
				if cr.Benefit != nil && cr.Benefit.Amount > 0 {
					res.Amount = cr.Benefit.Amount
				} else if current.Benefit != nil {
					res.Amount = current.Benefit.Amount
				}
				res.Message = fmt.Sprintf("签到成功 (+%d credits)", res.Amount)
				s.invalidateQuotaCache(cred.accountKey())
				return res
			}
			res.Message = firstNonEmpty(cr.ErrorMessage, cr.FailureCode, fmt.Sprintf("HTTP %d", claimResp.StatusCode))
			return res
		case "CLAIMED":
			if !isTodayRoundWindow(*current, now) {
				res.Status = "window_not_open"
				res.Message = fmt.Sprintf("新一轮签到窗口 %02d:00 (UTC+8) 开启", dailyRoundHour)
				return res
			}
			res.Status = "already_claimed"
			res.Message = "本轮已签到"
			return res
		default:
			res.Status = "no_campaign"
			res.Message = firstNonEmpty(current.UnavailableReason, "活动状态: "+current.ClaimStatus)
			return res
		}
	}

	if past != nil {
		if strings.EqualFold(past.ClaimStatus, "CLAIMED") {
			res.Status = "window_not_open"
			res.Message = fmt.Sprintf("新一轮签到窗口 %02d:00 (UTC+8) 开启", dailyRoundHour)
			return res
		}
		res.Status = "window_missed"
		res.Message = "上一轮窗口已结束且未领取（官方不补领）"
		return res
	}
	if blocked != nil {
		res.Status = "no_campaign"
		res.Message = "需先完成前置成就: " + blocked.RequiredAchievementKey
		return res
	}
	res.Status = "no_campaign"
	if payload.ShowCampaign != nil && !*payload.ShowCampaign {
		msg := "上游未展示活动（showCampaign=false），仅凭此状态无法判断账号资格；新号需先在官方桌面端登录一次"
		if cred.Site.ProviderID == ProviderIntl && !id.Native() {
			msg += "。国际版活动需配置官方桌面端 runtime-info 的 machine_token + machine_type"
		}
		res.Message = msg
	} else if cred.Site.ProviderID == ProviderIntl && !id.Native() {
		res.Message = "国际版活动需配置官方桌面端 runtime-info 的 machine_token + machine_type"
	} else {
		res.Message = "当前无可用签到活动"
	}
	return res
}

func (s *Service) claimProUpgrade(callbackID string, cred ResolvedCredential) (ok bool, status string, msg string) {
	bearer, err := s.quotaBearerToken(callbackID, cred)
	if err != nil {
		return false, "error", err.Error()
	}
	cfg := s.getConfig()
	headers := campaignHeaders(bearer, cfg.resolveCampaignIdentity(cred))

	var eligResp pluginapi.HTTPResponse
	var activeBase string
	for _, base := range cred.Site.openAPICandidates() {
		eligResp, err = s.doHTTP(callbackID, http.MethodGet, base+proEligibilityPath, headers, nil)
		activeBase = base
		if err == nil && eligResp.StatusCode < 500 && !isRegionOrHostNotFound(eligResp.StatusCode, eligResp.Body) {
			break
		}
	}
	if err != nil {
		return false, "error", err.Error()
	}
	if eligResp.StatusCode == http.StatusNotFound || eligResp.StatusCode == http.StatusForbidden || eligResp.StatusCode == http.StatusGone {
		return false, "unavailable", "Pro 升级福利包活动当前不可用"
	}
	if eligResp.StatusCode != http.StatusOK {
		return false, "error", fmt.Sprintf("eligibility HTTP %d", eligResp.StatusCode)
	}
	claimResp, err := s.doHTTP(callbackID, http.MethodPost, activeBase+proClaimPath, headers, []byte("{}"))
	if err != nil {
		return false, "error", err.Error()
	}
	if claimResp.StatusCode == http.StatusConflict || strings.Contains(strings.ToUpper(string(claimResp.Body)), "ALREADY") {
		return true, "already_claimed", "Pro 升级福利包已领取过"
	}
	if claimResp.StatusCode >= 200 && claimResp.StatusCode < 300 {
		s.invalidateQuotaCache(cred.accountKey())
		return true, "claimed", "Pro 升级福利包领取成功"
	}
	return false, "error", fmt.Sprintf("claim HTTP %d: %s", claimResp.StatusCode, truncateMsg(string(claimResp.Body), 160))
}
