package qoder

import (
	"encoding/json"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	modelCatalogTTL       = 15 * time.Minute
	formatOpenAIChat      = "openai/chat-completions"
	formatAnthropic       = "anthropic/messages"
	formatOpenAIResponses = "openai/responses"
)

// ModelMeta describes a Qoder model discovered from upstream or static fallback.
type ModelMeta struct {
	ID               string         `json:"id"`           // canonical public slug (e.g. "deepseek-v4-pro")
	UpstreamKey      string         `json:"upstream_key"` // Qoder model_config.key (e.g. "dmodel")
	DisplayName      string         `json:"display_name"`
	Format           string         `json:"format"`
	PriceFactor      float64        `json:"price_factor"`
	Free             bool           `json:"free"`
	Vision           bool           `json:"vision"`
	Reasoning        bool           `json:"reasoning"`
	ContextLength    int64          `json:"context_length"`
	MaxOutputTokens  int64          `json:"max_output_tokens,omitempty"`
	SupportedEfforts []string       `json:"supported_efforts,omitempty"`
	DefaultEffort    string         `json:"default_effort,omitempty"`
	HasThinkingCfg   bool           `json:"-"`
	ModelParams      map[string]any `json:"model_params,omitempty"`
	AliasOf          string         `json:"alias_of,omitempty"`
}

var effortRank = map[string]int{
	"low":    1,
	"medium": 2,
	"high":   3,
	"xhigh":  4,
	"max":    5,
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// normalizeReasoningEffort maps a requested reasoning effort to the closest level
// officially supported by the model's thinking_config (matching qoder2api-hub).
func normalizeReasoningEffort(effort string, meta ModelMeta) (string, string) {
	e := strings.ToLower(strings.TrimSpace(effort))
	if e == "" {
		return "", ""
	}
	switch e {
	case "none", "off", "disabled", "false", "0":
		return "none", ""
	}
	if !meta.HasThinkingCfg {
		return e, ""
	}
	if len(meta.SupportedEfforts) == 0 {
		return "", "dropped (model has no effort levels; use none to disable)"
	}
	for _, sup := range meta.SupportedEfforts {
		if strings.EqualFold(sup, e) {
			return sup, ""
		}
	}
	want, known := effortRank[e]
	if !known {
		def := firstNonEmpty(meta.DefaultEffort, meta.SupportedEfforts[0])
		return def, "unknown level -> " + def
	}
	defRank, hasDef := effortRank[meta.DefaultEffort]
	if !hasDef {
		defRank = want
	}
	best := meta.SupportedEfforts[0]
	bestDist := 1 << 30
	bestDefDist := 1 << 30
	for _, cand := range meta.SupportedEfforts {
		r := effortRank[cand]
		d := absInt(r - want)
		dd := absInt(r - defRank)
		if d < bestDist || (d == bestDist && dd < bestDefDist) {
			best = cand
			bestDist = d
			bestDefDist = dd
		}
	}
	return best, "unsupported level " + e + " -> " + best
}

func extractThinkingEfforts(m map[string]any) (hasCfg bool, supported []string, def string) {
	tc, ok := m["thinking_config"].(map[string]any)
	if !ok || tc == nil {
		return false, nil, ""
	}
	en, ok := tc["enabled"].(map[string]any)
	if !ok || en == nil {
		return true, nil, ""
	}
	effMap, ok := en["efforts"].(map[string]any)
	if !ok || len(effMap) == 0 {
		return true, nil, ""
	}
	for k, v := range effMap {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" {
			continue
		}
		supported = append(supported, lk)
		if vm, ok := v.(map[string]any); ok {
			if isDef, _ := vm["is_default"].(bool); isDef {
				def = lk
			}
		}
	}
	sort.Slice(supported, func(i, j int) bool {
		ri, okI := effortRank[supported[i]]
		rj, okJ := effortRank[supported[j]]
		if okI && okJ && ri != rj {
			return ri < rj
		}
		return supported[i] < supported[j]
	})
	if def == "" && len(supported) > 0 {
		def = supported[len(supported)/2]
	}
	return true, supported, def
}

type cachedCatalog struct {
	Models    []ModelMeta
	FetchedAt time.Time
}

// Static fallback catalog aligned with qoder2api-hub/qoder_catalog_intl.json.
var staticIntlModels = []ModelMeta{
	{ID: "deepseek-flash", UpstreamKey: "dfmodel", DisplayName: "DeepSeek-Flash", Format: formatOpenAIChat, PriceFactor: 0.1, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "deepseek-v4-pro", UpstreamKey: "dmodel", DisplayName: "DeepSeek-V4-Pro", Format: formatOpenAIChat, PriceFactor: 0.5, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"high", "max"}, DefaultEffort: "max"},
	{ID: "qwen3.8-flash", UpstreamKey: "qfmodel", DisplayName: "Qwen3.8-Flash", Format: formatOpenAIChat, PriceFactor: 0.0, Free: true, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "xhigh"}, DefaultEffort: "medium"},
	{ID: "qwen3.8-max", UpstreamKey: "qmodel_38max", DisplayName: "Qwen3.8-Max", Format: formatOpenAIChat, PriceFactor: 0.5, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "xhigh"}, DefaultEffort: "xhigh"},
	{ID: "glm-5.3-flash", UpstreamKey: "gfmodel", DisplayName: "GLM-5.3-Flash", Format: formatOpenAIChat, PriceFactor: 0.1, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"high", "max"}, DefaultEffort: "max"},
	{ID: "glm-5.3", UpstreamKey: "gmodel", DisplayName: "GLM-5.3", Format: formatOpenAIChat, PriceFactor: 0.8, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "minimax-m3", UpstreamKey: "mmodel", DisplayName: "MiniMax-M3", Format: formatOpenAIChat, PriceFactor: 0.2, Vision: true, Reasoning: false, ContextLength: 180000, MaxOutputTokens: 16384},
	{ID: "kimi-k3", UpstreamKey: "kmodel_latest", DisplayName: "Kimi-K3", Format: formatOpenAIChat, PriceFactor: 1.4, Vision: true, Reasoning: false, ContextLength: 180000, MaxOutputTokens: 16384, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "efficient", UpstreamKey: "efficient", DisplayName: "Efficient", Format: formatOpenAIChat, PriceFactor: 0.3, Vision: true, Reasoning: false, ContextLength: 200000, MaxOutputTokens: 16384},
	{ID: "performance", UpstreamKey: "performance", DisplayName: "Performance", Format: formatOpenAIChat, PriceFactor: 1.1, Vision: true, Reasoning: false, ContextLength: 1000000, MaxOutputTokens: 16384, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "high", "xhigh", "max"}, DefaultEffort: "medium"},
	{ID: "ultimate", UpstreamKey: "ultimate", DisplayName: "Ultimate", Format: formatOpenAIChat, PriceFactor: 2.0, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "high", "xhigh", "max"}, DefaultEffort: "high"},
	{ID: "qoduck", UpstreamKey: "lmodel", DisplayName: "QoDuck", Format: formatOpenAIChat, PriceFactor: 0.0, Free: true, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "xhigh"}, DefaultEffort: "high"},
	{ID: "hungerg", UpstreamKey: "HungerG", DisplayName: "HungerG", Format: formatOpenAIChat, PriceFactor: 0.0, Free: true, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "high", "max"}, DefaultEffort: "high"},
}

var staticCNModels = []ModelMeta{
	{ID: "deepseek-flash", UpstreamKey: "dfmodel", DisplayName: "DeepSeek-Flash", Format: formatOpenAIChat, PriceFactor: 0.1, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "deepseek-v4-pro", UpstreamKey: "dmodel", DisplayName: "DeepSeek-V4-Pro", Format: formatOpenAIChat, PriceFactor: 0.5, Vision: true, Reasoning: true, ContextLength: 1000000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"high", "max"}, DefaultEffort: "max"},
	{ID: "qwen3.8-flash", UpstreamKey: "qfmodel", DisplayName: "Qwen3.8-Flash", Format: formatOpenAIChat, PriceFactor: 0.0, Free: true, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "xhigh"}, DefaultEffort: "medium"},
	{ID: "qwen3.8-max", UpstreamKey: "qmodel_38max", DisplayName: "Qwen3.8-Max", Format: formatOpenAIChat, PriceFactor: 0.5, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "medium", "xhigh"}, DefaultEffort: "xhigh"},
	{ID: "glm-5.3", UpstreamKey: "gmodel", DisplayName: "GLM-5.3", Format: formatOpenAIChat, PriceFactor: 0.8, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "kimi-k2.8-preview", UpstreamKey: "kmodel", DisplayName: "Kimi-K2.8-Preview", Format: formatOpenAIChat, PriceFactor: 0.8, Vision: true, Reasoning: true, ContextLength: 180000, MaxOutputTokens: 32768, HasThinkingCfg: true, SupportedEfforts: []string{"low", "high", "max"}, DefaultEffort: "max"},
	{ID: "minimax-m3", UpstreamKey: "mmodel", DisplayName: "MiniMax-M3", Format: formatOpenAIChat, PriceFactor: 0.2, Vision: true, Reasoning: false, ContextLength: 180000, MaxOutputTokens: 16384},
}

func staticModelsForSite(site SiteProfile) []ModelMeta {
	if site.ProviderID == ProviderCN {
		return append([]ModelMeta(nil), staticCNModels...)
	}
	return append([]ModelMeta(nil), staticIntlModels...)
}

func canonicalModelID(displayName, key string) string {
	slug := strings.ToLower(strings.TrimSpace(displayName))
	slug = strings.Join(strings.Fields(slug), "-")
	if slug == "" {
		slug = strings.ToLower(strings.TrimSpace(key))
	}
	return slug
}

func parseModelEntry(m map[string]any) (ModelMeta, bool) {
	key := strings.TrimSpace(asString(m["key"]))
	if key == "" || key == "auto" {
		return ModelMeta{}, false
	}
	disp := firstNonEmpty(asString(m["display_name"]), asString(m["displayName"]), key)
	id := canonicalModelID(disp, key)
	if id == "" {
		return ModelMeta{}, false
	}
	var pf float64 = 1.0
	isFree := false
	if v, ok := m["price_factor"].(float64); ok {
		pf = v
		isFree = v == 0
	}
	isVL, _ := m["is_vl"].(bool)
	isReas, _ := m["is_reasoning"].(bool)
	ctxLen := int64(asFloat(m["max_input_tokens"]))
	if ctxLen == 0 {
		if cc, ok := m["context_config"].(map[string]any); ok {
			for _, rawCfg := range cc {
				if cm, ok := rawCfg.(map[string]any); ok {
					if tc := int64(asFloat(cm["token_count"])); tc > 0 {
						ctxLen = tc
						if def, _ := cm["is_default"].(bool); def {
							break
						}
					}
				}
			}
		}
	}
	if ctxLen <= 0 {
		ctxLen = 180000
	}
	maxOut := int64(16384)
	if isReas {
		maxOut = 32768
	}
	hasCfg, supported, defEffort := extractThinkingEfforts(m)
	return ModelMeta{
		ID:               id,
		UpstreamKey:      key,
		DisplayName:      disp,
		Format:           formatOpenAIChat,
		PriceFactor:      pf,
		Free:             isFree,
		Vision:           isVL,
		Reasoning:        isReas,
		ContextLength:    ctxLen,
		MaxOutputTokens:  maxOut,
		HasThinkingCfg:   hasCfg,
		SupportedEfforts: supported,
		DefaultEffort:    defEffort,
	}, true
}

// ParseQoderModelListV3 parses Qoder desktop 0.6.12 GET /qsvr/api/v3/model/list?categories=qcode.
func ParseQoderModelListV3(body []byte) []ModelMeta {
	var raw map[string]any
	if json.Unmarshal(body, &raw) != nil || len(raw) == 0 {
		return nil
	}
	rows, ok := raw["qcode"].([]any)
	if !ok || len(rows) == 0 {
		return nil
	}
	seenKey := map[string]bool{}
	seenID := map[string]bool{}
	var out []ModelMeta
	for _, it := range rows {
		m, ok := it.(map[string]any)
		if !ok || m == nil {
			continue
		}
		meta, ok := parseModelEntry(m)
		if !ok || seenKey[meta.UpstreamKey] || seenID[meta.ID] {
			continue
		}
		seenKey[meta.UpstreamKey] = true
		seenID[meta.ID] = true
		out = append(out, meta)
	}
	return out
}

// ParseQoderModelList parses /algo/api/v2/model/list?Encode=1 across mainstream
// categories (all entries) and extra product-line projections (enable==true only,
// catching free models such as QoDuck / lmodel and HungerG).
func ParseQoderModelList(body []byte) []ModelMeta {
	var raw map[string]any
	if json.Unmarshal(body, &raw) != nil || len(raw) == 0 {
		return nil
	}
	mainCats := []string{"assistant", "developer", "chat"}
	extraCats := []string{"app", "qwork", "qwake", "inline", "quest", "experts", "nap", "byok_enterprise", "byok_teams"}

	seenKey := map[string]bool{}
	seenID := map[string]bool{}
	var out []ModelMeta

	appendCat := func(items []any, onlyEnabled bool) {
		for _, it := range items {
			m, ok := it.(map[string]any)
			if !ok || m == nil {
				continue
			}
			if onlyEnabled {
				if en, _ := m["enable"].(bool); !en {
					continue
				}
			}
			meta, ok := parseModelEntry(m)
			if !ok || seenKey[meta.UpstreamKey] || seenID[meta.ID] {
				continue
			}
			seenKey[meta.UpstreamKey] = true
			seenID[meta.ID] = true
			out = append(out, meta)
		}
	}

	for _, cat := range mainCats {
		if arr, ok := raw[cat].([]any); ok {
			appendCat(arr, false)
		}
	}
	for _, cat := range extraCats {
		if arr, ok := raw[cat].([]any); ok {
			appendCat(arr, true)
		}
	}
	return out
}

func mergeModelLists(primary, secondary []ModelMeta) []ModelMeta {
	seenKey := map[string]bool{}
	seenID := map[string]bool{}
	out := make([]ModelMeta, 0, len(primary)+len(secondary))
	for _, list := range [][]ModelMeta{primary, secondary} {
		for _, m := range list {
			if seenKey[m.UpstreamKey] || seenID[m.ID] {
				continue
			}
			seenKey[m.UpstreamKey] = true
			seenID[m.ID] = true
			out = append(out, m)
		}
	}
	return out
}

func (s *Service) discoverModels(callbackID string, cred ResolvedCredential) []ModelMeta {
	fallback := staticModelsForSite(cred.Site)
	if s.RPC == nil || strings.TrimSpace(callbackID) == "" {
		return fallback
	}
	key := cred.cacheKey()
	now := s.now()

	s.mu.Lock()
	if cached, ok := s.modelCache[key]; ok && now.Sub(cached.FetchedAt) < modelCatalogTTL && len(cached.Models) > 0 {
		out := append([]ModelMeta(nil), cached.Models...)
		s.mu.Unlock()
		return out
	}
	s.mu.Unlock()

	cs, err := s.ensureCosySession(callbackID, cred)
	if err != nil {
		return fallback
	}
	cfg := s.getConfig()
	bearer := cs.Identity.SecurityOauthToken
	if bearer == "" {
		bearer = cred.Token
	}

	// Desktop 0.6.12 V3 qcode catalog (raw Bearer token, no Cosy signature)
	var v3Models []ModelMeta
	if bearer != "" {
		v3Headers := make(http.Header)
		v3Headers.Set("Accept", "application/json")
		v3Headers.Set("Accept-Encoding", "identity")
		v3Headers.Set("Authorization", "Bearer "+bearer)
		v3Headers.Set("Cosy-Clienttype", "10")
		v3Headers.Set("Cosy-Version", CosyVersion)
		v3Headers.Set("Cosy-Machineid", cs.MachineID)
		v3Headers.Set("User-Agent", CosyUserAgent)
		for _, base := range cred.Site.ModelListGateways {
			target := strings.TrimRight(base, "/") + ModelsV3Path
			resp, dErr := s.doHTTP(callbackID, http.MethodGet, target, v3Headers, nil)
			if dErr != nil || resp.StatusCode != http.StatusOK {
				continue
			}
			if parsed := ParseQoderModelListV3(resp.Body); len(parsed) > 0 {
				v3Models = parsed
				break
			}
		}
	}

	// Legacy V2 signed catalog (full multi-category coverage; signs EncodeCosyBody("{}"))
	var v2Models []ModelMeta
	signBody, _ := EncodeCosyBody([]byte("{}"))
	for _, base := range cred.Site.ModelListGateways {
		target := strings.TrimRight(base, "/") + ModelsPathWithQuery
		h, hErr := cs.BuildCosyHeadersWithProfile(ModelsPathSig, signBody, "application/json", now, nil, cfg.CosyProfile, false)
		if hErr != nil {
			continue
		}
		resp, dErr := s.doHTTP(callbackID, http.MethodGet, target, h, nil)
		if dErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		if parsed := ParseQoderModelList(resp.Body); len(parsed) > 0 {
			v2Models = parsed
			break
		}
	}

	discovered := mergeModelLists(v3Models, v2Models)
	if len(discovered) == 0 {
		return fallback
	}

	s.mu.Lock()
	s.modelCache[key] = cachedCatalog{
		Models:    append([]ModelMeta(nil), discovered...),
		FetchedAt: now,
	}
	for _, m := range discovered {
		s.knownModels[cred.Provider+":"+m.ID] = m
		s.knownModels[cred.Provider+":"+strings.ToLower(m.UpstreamKey)] = m
	}
	s.mu.Unlock()
	return discovered
}

func (s *Service) lookupModelMeta(provider, modelID string) ModelMeta {
	low := strings.ToLower(strings.TrimSpace(modelID))
	s.mu.Lock()
	if m, ok := s.knownModels[provider+":"+low]; ok {
		s.mu.Unlock()
		return m
	}
	s.mu.Unlock()

	list := staticIntlModels
	if provider == ProviderCN {
		list = staticCNModels
	}
	for _, m := range list {
		if strings.EqualFold(m.ID, low) || strings.EqualFold(m.UpstreamKey, low) {
			return m
		}
	}
	// Fallback family mapping (from freetier2api-plugin)
	upstreamKey := low
	switch {
	case strings.Contains(low, "deepseek") && strings.Contains(low, "flash"):
		upstreamKey = "dfmodel"
	case strings.Contains(low, "deepseek"):
		upstreamKey = "dmodel"
	case strings.Contains(low, "opus"):
		upstreamKey = "qmodel_38max"
	case strings.Contains(low, "sonnet"), strings.Contains(low, "gemini"):
		upstreamKey = "gmodel"
	case strings.Contains(low, "haiku"):
		upstreamKey = "qfmodel"
	}
	return ModelMeta{
		ID:              modelID,
		UpstreamKey:     upstreamKey,
		DisplayName:     modelID,
		Format:          formatOpenAIChat,
		Reasoning:       true,
		ContextLength:   180000,
		MaxOutputTokens: 32768,
	}
}

func applyAliases(defs []ModelMeta, aliases map[string]string) []ModelMeta {
	if len(aliases) == 0 {
		return defs
	}
	byID := make(map[string]ModelMeta, len(defs))
	for _, d := range defs {
		byID[strings.ToLower(d.ID)] = d
	}
	out := append([]ModelMeta(nil), defs...)
	for alias, target := range aliases {
		lowA := strings.ToLower(strings.TrimSpace(alias))
		if _, exists := byID[lowA]; exists {
			continue
		}
		if base, ok := byID[strings.ToLower(strings.TrimSpace(target))]; ok {
			cp := base
			cp.ID = alias
			cp.AliasOf = target
			out = append(out, cp)
			byID[lowA] = cp
		}
	}
	return out
}

func buildModelInfos(defs []ModelMeta, prefix, owner string) []pluginapi.ModelInfo {
	prefix = strings.Trim(strings.TrimSpace(prefix), "/")
	owner = firstNonEmpty(owner, ProviderIntl)
	out := make([]pluginapi.ModelInfo, 0, len(defs))
	for _, m := range defs {
		id := m.ID
		if prefix != "" && m.AliasOf == "" {
			id = prefix + "/" + m.ID
		}
		mods := []string{"text"}
		if m.Vision {
			mods = append(mods, "image")
		}
		ctxLen := m.ContextLength
		if ctxLen <= 0 {
			ctxLen = 180000
		}
		maxOut := m.MaxOutputTokens
		if maxOut <= 0 {
			maxOut = 32768
		}
		out = append(out, pluginapi.ModelInfo{
			ID:                         id,
			Object:                     "model",
			OwnedBy:                    owner,
			Type:                       "chat",
			DisplayName:                firstNonEmpty(m.DisplayName, m.ID),
			Name:                       m.ID,
			InputTokenLimit:            ctxLen,
			OutputTokenLimit:           maxOut,
			ContextLength:              ctxLen,
			MaxCompletionTokens:        maxOut,
			SupportedGenerationMethods: []string{"chat"},
			SupportedParameters:        []string{"temperature", "top_p", "max_tokens", "stream", "tools", "tool_choice"},
			SupportedInputModalities:   mods,
			SupportedOutputModalities:  []string{"text"},
		})
	}
	return out
}

func modelMatchesRule(m pluginapi.ModelInfo, rule string) bool {
	r := strings.TrimSpace(rule)
	if r == "" {
		return false
	}
	for _, cand := range []string{m.ID, m.Name} {
		if cand == "" {
			continue
		}
		if strings.EqualFold(cand, r) {
			return true
		}
		if matched, err := path.Match(strings.ToLower(r), strings.ToLower(cand)); err == nil && matched {
			return true
		}
	}
	return false
}

func modelMatchesAnyRule(m pluginapi.ModelInfo, rules []string) bool {
	for _, r := range rules {
		if modelMatchesRule(m, r) {
			return true
		}
	}
	return false
}

func (s *Service) modelsForAuth(req pluginapi.AuthModelRequest, callbackID string) (pluginapi.ModelResponse, error) {
	var doc CredentialFile
	if len(req.StorageJSON) > 0 {
		_ = json.Unmarshal(req.StorageJSON, &doc)
	}
	site := resolveSiteFromDoc(doc, req.AuthProvider)
	metadataDisabled, _ := req.Metadata["disabled"].(bool)
	if doc.Disabled || metadataDisabled {
		return pluginapi.ModelResponse{Provider: site.ProviderID, Models: []pluginapi.ModelInfo{}}, nil
	}

	defs := staticModelsForSite(site)
	if cred, err := s.resolveCredential(req.StorageJSON, site.ProviderID); err == nil {
		defs = s.discoverModels(callbackID, cred)
	}

	cfg := s.getConfig()
	defs = applyAliases(defs, cfg.ModelAliases)

	rules := make([]string, 0, len(cfg.DisabledModels)+len(doc.ExcludedModels)+8)
	rules = append(rules, cfg.DisabledModels...)
	rules = append(rules, req.Host.ExcludedModels[site.ProviderID]...)
	rules = append(rules, doc.ExcludedModels...)

	all := buildModelInfos(defs, cfg.ModelPrefix, site.ProviderID)
	filtered := make([]pluginapi.ModelInfo, 0, len(all))
	for _, m := range all {
		if !modelMatchesAnyRule(m, rules) {
			filtered = append(filtered, m)
		}
	}
	return pluginapi.ModelResponse{Provider: site.ProviderID, Models: filtered}, nil
}

func parseModelAndEffort(rawModel, prefix string, aliases map[string]string) (displayModel, resolvedModel, suffixEffort string) {
	m := strings.TrimSpace(rawModel)
	if prefix != "" && strings.HasPrefix(m, prefix+"/") {
		m = strings.TrimPrefix(m, prefix+"/")
	}
	if idx := strings.LastIndex(m, "@"); idx > 0 {
		cand := strings.ToLower(strings.TrimSpace(m[idx+1:]))
		if isValidEffort(cand) {
			suffixEffort = cand
			m = strings.TrimSpace(m[:idx])
		}
	}
	displayModel = m
	resolvedModel = m
	for k, v := range aliases {
		if strings.EqualFold(strings.TrimSpace(k), m) && strings.TrimSpace(v) != "" {
			resolvedModel = strings.TrimSpace(v)
			break
		}
	}
	return displayModel, resolvedModel, suffixEffort
}
