package qoder

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
)

type hostAuthListEntry struct {
	ID            string `json:"id,omitempty"`
	AuthIndex     string `json:"auth_index,omitempty"`
	Name          string `json:"name"`
	Type          string `json:"type,omitempty"`
	Provider      string `json:"provider,omitempty"`
	Label         string `json:"label,omitempty"`
	Status        string `json:"status,omitempty"`
	StatusMessage string `json:"status_message,omitempty"`
	Disabled      bool   `json:"disabled,omitempty"`
}

type hostAuthGetResult struct {
	AuthIndex string          `json:"auth_index"`
	Name      string          `json:"name"`
	Path      string          `json:"path"`
	JSON      json.RawMessage `json:"json"`
}

// PoolAccountView is the unified per-account view rendered in the CPAMP pool table.
type PoolAccountView struct {
	AuthIndex      string         `json:"auth_index"`
	FileName       string         `json:"file_name"`
	AccountKey     string         `json:"account_key"`
	Provider       string         `json:"provider"`
	Region         string         `json:"region"`
	Label          string         `json:"label"`
	Email          string         `json:"email,omitempty"`
	PlanName       string         `json:"plan_name"`
	AuthKind       string         `json:"auth_kind,omitempty"`
	Disabled       bool           `json:"disabled"`
	Status         string         `json:"status"`
	Priority       int            `json:"priority"`
	ProxyURL       string         `json:"proxy_url,omitempty"`
	HasMachineID   bool           `json:"has_machine_identity"`
	UserQuota      *QuotaBucket   `json:"user_quota,omitempty"`
	AddonQuota     *QuotaBucket   `json:"addon_quota,omitempty"`
	OrgPackage     *QuotaBucket   `json:"org_package,omitempty"`
	RemainingTotal float64        `json:"remaining_total"`
	QuotaAgeSec    int64          `json:"quota_age_sec"`
	Requests       int64          `json:"requests"`
	Successes      int64          `json:"successes"`
	Failures       int64          `json:"failures"`
	LastModel      string         `json:"last_model,omitempty"`
	LastStatus     string         `json:"last_status,omitempty"`
	LastUsedAt     string         `json:"last_used_at,omitempty"`
	Policy         *AccountPolicy `json:"policy,omitempty"`
}

func isQoderProvider(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	return p == ProviderIntl || p == ProviderCN
}

func (s *Service) hostListQoderAuths() ([]hostAuthListEntry, error) {
	if s.RPC == nil {
		return nil, fault("host_unavailable", "cpa-qoder: host RPC unavailable", http.StatusServiceUnavailable)
	}
	raw, err := s.RPC(pluginabi.MethodHostAuthList, map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Files []hostAuthListEntry `json:"files"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fault("upstream_error", "cpa-qoder: malformed host.auth.list payload", http.StatusBadGateway)
	}
	out := make([]hostAuthListEntry, 0, len(parsed.Files))
	for _, f := range parsed.Files {
		if isQoderProvider(f.Provider) || isQoderProvider(f.Type) {
			out = append(out, f)
		}
	}
	return out, nil
}

func (s *Service) hostGetAuth(authIndex string) (hostAuthGetResult, error) {
	var out hostAuthGetResult
	if s.RPC == nil {
		return out, fault("host_unavailable", "cpa-qoder: host RPC unavailable", http.StatusServiceUnavailable)
	}
	raw, err := s.RPC(pluginabi.MethodHostAuthGet, map[string]any{"auth_index": authIndex})
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fault("upstream_error", "cpa-qoder: malformed host.auth.get payload", http.StatusBadGateway)
	}
	return out, nil
}

func (s *Service) hostSaveAuth(fileName string, rawJSON []byte) error {
	if s.RPC == nil {
		return fault("host_unavailable", "cpa-qoder: host RPC unavailable", http.StatusServiceUnavailable)
	}
	name := filepath.Base(strings.TrimSpace(fileName))
	if name == "" || name == "." || name == "/" {
		return fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: invalid auth filename", http.StatusBadRequest)
	}
	_, err := s.RPC(pluginabi.MethodHostAuthSave, map[string]any{
		"name": name,
		"json": json.RawMessage(rawJSON),
	})
	return err
}

func (s *Service) buildPoolAccounts() ([]PoolAccountView, error) {
	entries, err := s.hostListQoderAuths()
	if err != nil {
		return nil, err
	}
	cfg := s.getConfig()
	now := s.now()

	s.mu.Lock()
	quotasCopy := make(map[string]QuotaSnapshot, len(s.quotas))
	for k, v := range s.quotas {
		quotasCopy[k] = v
	}
	statsCopy := make(map[string]AccountStats, len(s.stats))
	for k, v := range s.stats {
		if v != nil {
			statsCopy[k] = *v
		}
	}
	s.mu.Unlock()

	views := make([]PoolAccountView, 0, len(entries))
	for _, e := range entries {
		var doc CredentialFile
		fileName := firstNonEmpty(e.Name, e.ID)
		if e.AuthIndex != "" {
			if rec, gErr := s.hostGetAuth(e.AuthIndex); gErr == nil && len(rec.JSON) > 0 {
				_ = json.Unmarshal(rec.JSON, &doc)
				if rec.Name != "" {
					fileName = rec.Name
				}
			}
		}
		site := resolveSiteFromDoc(doc, firstNonEmpty(e.Provider, e.Type))
		uid := firstNonEmpty(doc.UID, doc.QoderAccountID, strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(fileName, ProviderIntl+"-"), ProviderCN+"-"), ".json"))
		acctKey := firstNonEmpty(doc.AccountID, site.ProviderID+"-"+uid)
		label := firstNonEmpty(doc.Label, doc.DisplayName, doc.Name, e.Label, doc.Email, uid)

		v := PoolAccountView{
			AuthIndex:    e.AuthIndex,
			FileName:     fileName,
			AccountKey:   acctKey,
			Provider:     site.ProviderID,
			Region:       site.Label,
			Label:        label,
			Email:        doc.Email,
			PlanName:     firstNonEmpty(doc.PlanName, doc.Plan, "Free"),
			AuthKind:     firstNonEmpty(doc.AuthKind, doc.AuthMode, "oauth"),
			Disabled:     e.Disabled || doc.Disabled,
			Status:       firstNonEmpty(e.Status, "active"),
			Priority:     doc.Priority,
			ProxyURL:     doc.ProxyURL,
			HasMachineID: doc.MachineToken != "" && doc.MachineType != "",
		}
		if ov, ok := cfg.AccountOverrides[acctKey]; ok {
			cp := ov
			v.Policy = &cp
			if ov.MachineToken != "" && ov.MachineType != "" {
				v.HasMachineID = true
			}
		}
		if !v.HasMachineID && cfg.MachineToken != "" && cfg.MachineType != "" {
			v.HasMachineID = true
		}
		if q, ok := quotasCopy[acctKey]; ok {
			v.PlanName = firstNonEmpty(q.PlanName, v.PlanName)
			v.UserQuota = q.UserQuota
			v.AddonQuota = q.AddonQuota
			v.OrgPackage = q.OrgPackage
			v.RemainingTotal = q.RemainingTotal
			if !q.FetchedAt.IsZero() {
				v.QuotaAgeSec = int64(now.Sub(q.FetchedAt).Seconds())
			}
		}
		if st, ok := statsCopy[acctKey]; ok {
			v.Requests = st.Requests
			v.Successes = st.Successes
			v.Failures = st.Failures
			v.LastModel = st.LastModel
			v.LastStatus = st.LastStatus
			v.LastUsedAt = st.LastUsedAt
		}
		views = append(views, v)
	}

	sort.Slice(views, func(i, j int) bool {
		if views[i].Priority != views[j].Priority {
			return views[i].Priority > views[j].Priority
		}
		if views[i].Disabled != views[j].Disabled {
			return !views[i].Disabled
		}
		return views[i].Label < views[j].Label
	})
	return views, nil
}

func (s *Service) refreshAllPoolQuotas(callbackID string) (refreshed int, failed int, errs []string) {
	entries, err := s.hostListQoderAuths()
	if err != nil {
		return 0, 1, []string{err.Error()}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, e := range entries {
		if e.AuthIndex == "" {
			continue
		}
		entry := e
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rec, gErr := s.hostGetAuth(entry.AuthIndex)
			if gErr != nil || len(rec.JSON) == 0 {
				mu.Lock()
				failed++
				errs = append(errs, firstNonEmpty(entry.Label, entry.Name)+": read failed")
				mu.Unlock()
				return
			}
			cred, rErr := s.resolveCredential(rec.JSON, firstNonEmpty(entry.Provider, entry.Type))
			if rErr != nil {
				mu.Lock()
				failed++
				errs = append(errs, fmt.Sprintf("%s: %v", firstNonEmpty(entry.Label, entry.Name), rErr))
				mu.Unlock()
				return
			}
			if _, qErr := s.fetchQuotaSnapshot(callbackID, cred, true); qErr != nil {
				mu.Lock()
				failed++
				errs = append(errs, fmt.Sprintf("%s: %v", cred.Label, qErr))
				mu.Unlock()
				return
			}
			mu.Lock()
			refreshed++
			mu.Unlock()
		}()
	}
	wg.Wait()
	return refreshed, failed, errs
}

func (s *Service) checkinPoolAccounts(callbackID, onlyAuthIndex string) []CheckinResult {
	entries, err := s.hostListQoderAuths()
	if err != nil {
		return []CheckinResult{{Status: "error", Message: err.Error()}}
	}
	var results []CheckinResult
	for _, e := range entries {
		if onlyAuthIndex != "" && e.AuthIndex != onlyAuthIndex {
			continue
		}
		if e.AuthIndex == "" {
			continue
		}
		rec, gErr := s.hostGetAuth(e.AuthIndex)
		if gErr != nil || len(rec.JSON) == 0 {
			results = append(results, CheckinResult{Label: firstNonEmpty(e.Label, e.Name), Status: "error", Message: "read failed"})
			continue
		}
		cred, rErr := s.resolveCredential(rec.JSON, firstNonEmpty(e.Provider, e.Type))
		if rErr != nil {
			results = append(results, CheckinResult{Label: firstNonEmpty(e.Label, e.Name), Status: "error", Message: rErr.Error()})
			continue
		}
		results = append(results, s.checkinAccount(callbackID, cred))
	}
	return results
}

func (s *Service) patchHostAuthFields(authIndex string, disabled *bool, priority *int, proxyURL *string, machineToken, machineType, machineCode *string) error {
	rec, err := s.hostGetAuth(authIndex)
	if err != nil {
		return err
	}
	obj := map[string]any{}
	if len(bytes.TrimSpace(rec.JSON)) > 0 {
		if err := json.Unmarshal(rec.JSON, &obj); err != nil {
			return fault("invalid_auth", "cpa-qoder: malformed stored credential JSON", http.StatusBadRequest)
		}
	}
	if disabled != nil {
		obj["disabled"] = *disabled
	}
	if priority != nil {
		obj["priority"] = *priority
	}
	if proxyURL != nil {
		if p := strings.TrimSpace(*proxyURL); p == "" {
			delete(obj, "proxy_url")
		} else {
			obj["proxy_url"] = p
		}
	}
	if machineToken != nil {
		if t := strings.TrimSpace(*machineToken); t == "" {
			delete(obj, "machine_token")
		} else {
			obj["machine_token"] = t
		}
	}
	if machineType != nil {
		if t := strings.TrimSpace(*machineType); t == "" {
			delete(obj, "machine_type")
		} else {
			obj["machine_type"] = t
		}
	}
	if machineCode != nil {
		if c := strings.TrimSpace(*machineCode); c == "" {
			delete(obj, "machine_code")
		} else {
			obj["machine_code"] = c
		}
	}
	updated, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return err
	}
	return s.hostSaveAuth(rec.Name, updated)
}

type transferBundle struct {
	Version    string            `json:"version"`
	ExportedAt string            `json:"exported_at"`
	Count      int               `json:"count"`
	Accounts   []json.RawMessage `json:"accounts"`
}

func (s *Service) exportPoolBundle(authIndices []string) (transferBundle, error) {
	entries, err := s.hostListQoderAuths()
	if err != nil {
		return transferBundle{}, err
	}
	want := map[string]bool{}
	for _, idx := range authIndices {
		if strings.TrimSpace(idx) != "" {
			want[strings.TrimSpace(idx)] = true
		}
	}
	bundle := transferBundle{
		Version:    s.version,
		ExportedAt: s.now().In(cstZone).Format("2006-01-02T15:04:05-07:00"),
		Accounts:   []json.RawMessage{},
	}
	for _, e := range entries {
		if len(want) > 0 && !want[e.AuthIndex] {
			continue
		}
		if e.AuthIndex == "" {
			continue
		}
		rec, gErr := s.hostGetAuth(e.AuthIndex)
		if gErr == nil && len(rec.JSON) > 0 {
			bundle.Accounts = append(bundle.Accounts, append(json.RawMessage(nil), rec.JSON...))
		}
	}
	bundle.Count = len(bundle.Accounts)
	return bundle, nil
}

// importPoolBundle accepts cpa-qoder transfer bundles, credential arrays, single objects,
// and qoder2api-hub export entries carrying a nested "secret" JSON string.
func (s *Service) importPoolBundle(raw []byte) (imported int, skipped int, errs []string) {
	var items []json.RawMessage
	var bundle struct {
		Accounts []json.RawMessage `json:"accounts"`
	}
	if json.Unmarshal(raw, &bundle) == nil && len(bundle.Accounts) > 0 {
		items = bundle.Accounts
	} else if json.Unmarshal(raw, &items) == nil && len(items) > 0 {
		// JSON array
	} else {
		var single map[string]any
		if json.Unmarshal(raw, &single) == nil && len(single) > 0 {
			items = []json.RawMessage{raw}
		}
	}
	if len(items) == 0 {
		return 0, 0, []string{"no valid Qoder credential objects found in payload"}
	}
	for i, item := range items {
		cred, err := s.resolveCredential(item, ProviderIntl)
		if err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("#%d: %v", i+1, err))
			continue
		}
		// Ensure normalized provider/region metadata is written so host routes it cleanly to cpa-qoder
		var obj map[string]any
		_ = json.Unmarshal(item, &obj)
		if obj == nil {
			obj = map[string]any{}
		}
		obj["type"] = cred.Provider
		obj["provider"] = cred.Provider
		obj["oauth_provider"] = cred.Provider
		if cred.UID == "" {
			cred.UID = randomUUID()
		}
		obj["uid"] = cred.UID
		obj["account_id"] = cred.accountKey()
		if _, has := obj["region"]; !has {
			obj["region"] = cred.Site.ID
		}
		outBytes, _ := json.MarshalIndent(obj, "", "  ")
		fileName := fmt.Sprintf("%s-%s.json", cred.Provider, cred.UID)
		if err := s.hostSaveAuth(fileName, outBytes); err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("%s: %v", cred.Label, err))
			continue
		}
		imported++
	}
	return imported, skipped, errs
}
