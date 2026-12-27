package qoder

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	deviceTokenPollPath    = "/api/v1/deviceToken/poll"
	deviceTokenRefreshPath = "/api/v1/deviceToken/refresh"
	jobTokenExchangePath   = "/api/v1/jobToken/exchange"
	jobTokenRefreshPath    = "/api/v1/jobToken/refresh"
	userInfoPath           = "/api/v1/userinfo"
	userPlanPath           = "/api/v2/user/plan"
	loginSessionTTL        = 10 * time.Minute
	spentRefreshTTL        = 3 * time.Minute
)

// CredentialFile is the JSON structure persisted in CPA's oauth auth directory.
type CredentialFile struct {
	Type                   string   `json:"type,omitempty"`
	Provider               string   `json:"provider,omitempty"`
	OAuthProvider          string   `json:"oauth_provider,omitempty"`
	AuthKind               string   `json:"auth_kind,omitempty"`
	AuthMode               string   `json:"auth_mode,omitempty"`
	Region                 string   `json:"region,omitempty"`
	AccountID              string   `json:"account_id,omitempty"`
	UID                    string   `json:"uid,omitempty"`
	QoderAccountID         string   `json:"qoder_account_id,omitempty"`
	QoderUserType          string   `json:"qoder_user_type,omitempty"`
	Name                   string   `json:"name,omitempty"`
	DisplayName            string   `json:"display_name,omitempty"`
	Label                  string   `json:"label,omitempty"`
	Email                  string   `json:"email,omitempty"`
	Origin                 string   `json:"origin,omitempty"`
	Token                  string   `json:"token,omitempty"`
	DeviceToken            string   `json:"device_token,omitempty"`
	AccessToken            string   `json:"access_token,omitempty"`
	PersonalToken          string   `json:"personal_token,omitempty"`
	PAT                    string   `json:"pat,omitempty"`
	QoderToken             string   `json:"qoder_token,omitempty"`
	APIKey                 string   `json:"api_key,omitempty"`
	Secret                 string   `json:"secret,omitempty"` // qoder2api-hub export format
	RefreshToken           string   `json:"refresh_token,omitempty"`
	MachineID              string   `json:"machine_id,omitempty"`
	MachineToken           string   `json:"machine_token,omitempty"`
	MachineType            string   `json:"machine_type,omitempty"`
	MachineCode            string   `json:"machine_code,omitempty"`
	OrganizationID         string   `json:"organization_id,omitempty"`
	PlanName               string   `json:"plan_name,omitempty"`
	Plan                   string   `json:"plan,omitempty"`
	ExpiresAt              string   `json:"expires_at,omitempty"`
	LastRefresh            string   `json:"last_refresh,omitempty"`
	UpdatedAt              string   `json:"updated_at,omitempty"`
	RefreshIntervalSeconds int      `json:"refresh_interval_seconds,omitempty"`
	Disabled               bool     `json:"disabled,omitempty"`
	ProxyURL               string   `json:"proxy_url,omitempty"`
	Priority               int      `json:"priority,omitempty"`
	ExcludedModels         []string `json:"excluded_models,omitempty"`
}

// ResolvedCredential is the normalized runtime credential used for upstream API calls.
type ResolvedCredential struct {
	Provider       string
	Site           SiteProfile
	AccountID      string
	UID            string
	Label          string
	Email          string
	Token          string // dt-... or pt-... (runtime bearer/source token)
	PersonalToken  string // preserved pt-... when logged in via PAT
	RefreshToken   string // drt-... or jrt-...
	MachineID      string
	MachineToken   string
	MachineType    string
	MachineCode    string
	OrganizationID string
	UserType       string
	PlanName       string
	ExpiresAt      time.Time
}

func (c ResolvedCredential) cacheKey() string {
	h := sha256.Sum256([]byte(c.Provider + "|" + c.UID + "|" + c.Token + "|" + c.RefreshToken))
	return hex.EncodeToString(h[:12])
}

func (c ResolvedCredential) accountKey() string {
	return firstNonEmpty(c.AccountID, c.Provider+"-"+c.UID, c.UID)
}

type loginSession struct {
	State     string
	Nonce     string
	Site      SiteProfile
	Verifier  string
	MachineID string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type spentRefresh struct {
	Result    pluginapi.AuthRefreshResponse
	CreatedAt time.Time
}

type userInfoData struct {
	UserID   string
	Name     string
	Email    string
	UserType string
	OrgID    string
	OrgName  string
}

func randomUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func generatePKCE() (verifier, challenge string) {
	var b [32]byte
	_, _ = rand.Read(b[:])
	verifier = base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func extractQoderTokens(doc CredentialFile) (token, refresh, personal string) {
	token = firstNonEmpty(doc.DeviceToken, doc.Token, doc.AccessToken, doc.PersonalToken, doc.PAT, doc.QoderToken, doc.APIKey)
	refresh = strings.TrimSpace(doc.RefreshToken)
	personal = firstNonEmpty(doc.PersonalToken, doc.PAT)

	if s := strings.TrimSpace(doc.Secret); s != "" {
		var inner map[string]any
		if json.Unmarshal([]byte(s), &inner) == nil && inner != nil {
			if token == "" {
				token = firstNonEmpty(
					asString(inner["device_token"]),
					asString(inner["token"]),
					asString(inner["access_token"]),
					asString(inner["personal_token"]),
					asString(inner["pat"]),
				)
			}
			if refresh == "" {
				refresh = strings.TrimSpace(asString(inner["refresh_token"]))
			}
		} else if token == "" {
			token = s
		}
	}
	if personal == "" && strings.HasPrefix(token, "pt-") {
		personal = token
	}
	return token, refresh, personal
}

func resolveSiteFromDoc(doc CredentialFile, fallbackProvider string) SiteProfile {
	for _, cand := range []string{doc.Type, doc.Provider, doc.OAuthProvider, doc.Region, fallbackProvider} {
		if site, ok := SiteForProvider(cand); ok {
			return site
		}
	}
	if site, ok := SiteForOrigin(doc.Origin); ok {
		return site
	}
	return SiteIntl
}

// isStrictlyOwnedByQoder enforces strict ownership so cpa-qoder never swallows
// WorkBuddy credentials (which also use dt- device tokens!).
func isStrictlyOwnedByQoder(doc CredentialFile, fileName, provider string) bool {
	for _, cand := range []string{doc.Type, doc.Provider, doc.OAuthProvider, provider} {
		if _, ok := SiteForProvider(cand); ok {
			return true
		}
	}
	if _, ok := SiteForOrigin(doc.Origin); ok {
		return true
	}
	tok, ref, pat := extractQoderTokens(doc)
	for _, v := range []string{tok, ref, pat} {
		if strings.HasPrefix(v, "pt-") || strings.HasPrefix(v, "drt-") || strings.HasPrefix(v, "jrt-") {
			return true
		}
	}
	if strings.TrimSpace(doc.Secret) != "" && (strings.Contains(strings.ToLower(fileName), "qoder") || doc.Region != "") {
		return true
	}
	lowName := strings.ToLower(strings.TrimSpace(fileName))
	if strings.HasPrefix(lowName, "qoder-") || strings.HasPrefix(lowName, "qoderglobal-") || strings.HasPrefix(lowName, "qodercn-") {
		return true
	}
	return false
}

func (s *Service) resolveCredential(storageJSON []byte, authProvider string) (ResolvedCredential, error) {
	var doc CredentialFile
	if len(storageJSON) == 0 || json.Unmarshal(storageJSON, &doc) != nil {
		return ResolvedCredential{}, fault("invalid_auth", "cpa-qoder: malformed credential JSON", http.StatusUnauthorized)
	}
	site := resolveSiteFromDoc(doc, authProvider)
	tok, refresh, personal := extractQoderTokens(doc)
	if tok == "" {
		return ResolvedCredential{}, fault("invalid_auth", "cpa-qoder: credential missing token", http.StatusUnauthorized)
	}
	var exp time.Time
	if doc.ExpiresAt != "" {
		exp = parseFlexibleTime(doc.ExpiresAt)
	}
	uid := firstNonEmpty(doc.UID, doc.QoderAccountID, strings.TrimPrefix(strings.TrimPrefix(doc.AccountID, ProviderIntl+"-"), ProviderCN+"-"))
	label := firstNonEmpty(doc.Label, doc.DisplayName, doc.Name, doc.Email, uid)
	accountID := firstNonEmpty(doc.AccountID, site.ProviderID+"-"+uid)
	seed := FingerprintSeed(uid, tok)
	mid := firstNonEmpty(doc.MachineID, DeriveMachineID(seed))

	return ResolvedCredential{
		Provider:       site.ProviderID,
		Site:           site,
		AccountID:      accountID,
		UID:            uid,
		Label:          label,
		Email:          doc.Email,
		Token:          tok,
		PersonalToken:  personal,
		RefreshToken:   refresh,
		MachineID:      mid,
		MachineToken:   strings.TrimSpace(doc.MachineToken),
		MachineType:    strings.TrimSpace(doc.MachineType),
		MachineCode:    strings.TrimSpace(doc.MachineCode),
		OrganizationID: doc.OrganizationID,
		UserType:       firstNonEmpty(doc.QoderUserType, "personal_standard"),
		PlanName:       firstNonEmpty(doc.PlanName, doc.Plan),
		ExpiresAt:      exp,
	}, nil
}

func parseFlexibleTime(v any) time.Time {
	switch tv := v.(type) {
	case string:
		tv = strings.TrimSpace(tv)
		if t, err := time.Parse(time.RFC3339Nano, tv); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse(time.RFC3339, tv); err == nil {
			return t.UTC()
		}
	case float64:
		n := int64(tv)
		if n > 1e12 {
			return time.UnixMilli(n).UTC()
		}
		if n > 1e9 {
			return time.Unix(n, 0).UTC()
		}
	}
	return time.Time{}
}

func (s *Service) startLogin(req pluginapi.AuthLoginStartRequest) (pluginapi.AuthLoginStartResponse, error) {
	site, ok := SiteForProvider(firstNonEmpty(req.Provider, ProviderIntl))
	if !ok {
		site = SiteIntl
	}
	state := randomUUID()
	nonce := randomUUID()
	verifier, challenge := generatePKCE()
	now := s.now()

	sess := &loginSession{
		State:     state,
		Nonce:     nonce,
		Site:      site,
		Verifier:  verifier,
		MachineID: randomUUID(),
		CreatedAt: now,
		ExpiresAt: now.Add(loginSessionTTL),
	}
	s.mu.Lock()
	for k, v := range s.logins {
		if now.After(v.ExpiresAt) {
			delete(s.logins, k)
		}
	}
	s.logins[state] = sess
	s.mu.Unlock()

	q := url.Values{}
	q.Set("nonce", nonce)
	q.Set("challenge", challenge)
	q.Set("challenge_method", "S256")
	q.Set("client_id", OAuthClientID)

	return pluginapi.AuthLoginStartResponse{
		Provider:  site.ProviderID,
		State:     state,
		URL:       site.DeviceLoginBase + "?" + q.Encode(),
		ExpiresAt: sess.ExpiresAt,
	}, nil
}

func (s *Service) pollLogin(req pluginapi.AuthLoginPollRequest, callbackID string) (pluginapi.AuthLoginPollResponse, error) {
	state := strings.TrimSpace(req.State)
	s.mu.Lock()
	sess, ok := s.logins[state]
	s.mu.Unlock()
	if !ok {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "login session not found or expired"}, nil
	}
	now := s.now()
	if now.After(sess.ExpiresAt) {
		s.mu.Lock()
		delete(s.logins, state)
		s.mu.Unlock()
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusError, Message: "login session expired"}, nil
	}

	q := url.Values{}
	q.Set("nonce", sess.Nonce)
	q.Set("verifier", sess.Verifier)
	q.Set("challenge_method", "S256")
	var resp pluginapi.HTTPResponse
	var err error
	for _, base := range sess.Site.openAPICandidates() {
		pollURL := base + deviceTokenPollPath + "?" + q.Encode()
		resp, err = s.doHTTP(callbackID, http.MethodGet, pollURL, http.Header{"Accept": {"application/json"}}, nil)
		if err == nil && resp.StatusCode < 500 && !isRegionOrHostNotFound(resp.StatusCode, resp.Body) {
			break
		}
	}
	if err != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}, nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusAccepted {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusError,
			Message: fmt.Sprintf("device token poll returned HTTP %d", resp.StatusCode),
		}, nil
	}

	var parsed struct {
		Token        string `json:"token"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Data         *struct {
			Token        string `json:"token"`
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			ExpiresIn    int64  `json:"expires_in"`
		} `json:"data"`
	}
	if json.Unmarshal(resp.Body, &parsed) != nil {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}, nil
	}
	tok := firstNonEmpty(parsed.Token, parsed.AccessToken)
	refresh := strings.TrimSpace(parsed.RefreshToken)
	expiresIn := parsed.ExpiresIn
	if parsed.Data != nil {
		tok = firstNonEmpty(tok, parsed.Data.Token, parsed.Data.AccessToken)
		refresh = firstNonEmpty(refresh, parsed.Data.RefreshToken)
		if expiresIn == 0 {
			expiresIn = parsed.Data.ExpiresIn
		}
	}
	if tok == "" {
		return pluginapi.AuthLoginPollResponse{Status: pluginapi.AuthLoginStatusPending}, nil
	}

	info, _ := s.fetchUserInfo(callbackID, sess.Site, tok)
	plan := s.fetchPlanName(callbackID, sess.Site, tok)
	uid := firstNonEmpty(info.UserID, randomUUID())
	label := firstNonEmpty(info.Name, info.Email, uid)
	exp := now.Add(7 * 24 * time.Hour).UTC()
	if expiresIn > 0 {
		exp = now.Add(time.Duration(expiresIn) * time.Second).UTC()
	}

	doc := CredentialFile{
		Type:                   sess.Site.ProviderID,
		Provider:               sess.Site.ProviderID,
		OAuthProvider:          sess.Site.ProviderID,
		AuthKind:               "oauth",
		AuthMode:               "oauth",
		Region:                 sess.Site.ID,
		AccountID:              sess.Site.ProviderID + "-" + uid,
		UID:                    uid,
		QoderAccountID:         uid,
		QoderUserType:          info.UserType,
		Name:                   label,
		DisplayName:            label,
		Label:                  label,
		Email:                  info.Email,
		Origin:                 sess.Site.OpenAPIBase,
		DeviceToken:            tok,
		RefreshToken:           refresh,
		MachineID:              DeriveMachineID(FingerprintSeed(uid, tok)),
		OrganizationID:         info.OrgID,
		PlanName:               plan,
		ExpiresAt:              exp.Format(time.RFC3339),
		LastRefresh:            now.UTC().Format(time.RFC3339),
		UpdatedAt:              now.UTC().Format(time.RFC3339),
		RefreshIntervalSeconds: RefreshLeadSeconds,
	}
	storageBytes, _ := json.MarshalIndent(doc, "", "  ")

	s.mu.Lock()
	delete(s.logins, state)
	s.mu.Unlock()

	fileName := fmt.Sprintf("%s-%s.json", sess.Site.ProviderID, uid)
	return pluginapi.AuthLoginPollResponse{
		Status: pluginapi.AuthLoginStatusSuccess,
		Auth: pluginapi.AuthData{
			Provider:         sess.Site.ProviderID,
			ID:               fileName,
			FileName:         fileName,
			Label:            label,
			StorageJSON:      storageBytes,
			NextRefreshAfter: exp.Add(-time.Duration(RefreshLeadSeconds) * time.Second),
		},
	}, nil
}

func (s *Service) exchangePATLogin(callbackID, provider, pat string) (CredentialFile, string, error) {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return CredentialFile{}, "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: personal_token (pt-...) is required", http.StatusBadRequest)
	}
	site, ok := SiteForProvider(firstNonEmpty(provider, ProviderIntl))
	if !ok {
		site = SiteIntl
	}
	now := s.now()
	seed := FingerprintSeed("", pat)
	mid := DeriveMachineID(seed)
	mtok := DeriveMachineToken(seed)
	mtype := DeriveMachineType(seed)

	var oauthTok, refreshTok, uid, name, email, userType string
	if jt, err := s.exchangeJobToken(callbackID, site, pat, mid, mtok, mtype, now); err == nil && asString(jt["securityOauthToken"]) != "" {
		oauthTok = asString(jt["securityOauthToken"])
		refreshTok = asString(jt["refreshToken"])
		uid = asString(jt["id"])
		name = asString(jt["name"])
		userType = asString(jt["userType"])
	} else {
		// Fallback: OpenAPI /api/v1/jobToken/exchange (qoder2api-hub path)
		payload, _ := json.Marshal(map[string]string{"personal_token": pat})
		h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
		resp, err2 := s.doHTTP(callbackID, http.MethodPost, site.OpenAPIBase+jobTokenExchangePath, h, payload)
		if err2 != nil {
			return CredentialFile{}, "", err2
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return CredentialFile{}, "", fault("invalid_auth", fmt.Sprintf("cpa-qoder: PAT exchange rejected (HTTP %d)", resp.StatusCode), resp.StatusCode)
		}
		var parsed map[string]any
		if json.Unmarshal(resp.Body, &parsed) != nil {
			return CredentialFile{}, "", fault("upstream_error", "cpa-qoder: invalid PAT exchange JSON", http.StatusBadGateway)
		}
		data := parsed
		if d, ok := parsed["data"].(map[string]any); ok && d != nil {
			data = d
		}
		oauthTok = firstNonEmpty(asString(data["token"]), asString(data["access_token"]), asString(data["securityOauthToken"]))
		refreshTok = firstNonEmpty(asString(data["refresh_token"]), asString(data["refreshToken"]))
		if oauthTok == "" {
			return CredentialFile{}, "", fault("invalid_auth", "cpa-qoder: PAT exchange response missing token", http.StatusUnauthorized)
		}
	}

	if info, err := s.fetchUserInfo(callbackID, site, oauthTok); err == nil {
		uid = firstNonEmpty(info.UserID, uid)
		name = firstNonEmpty(info.Name, name)
		email = info.Email
		userType = firstNonEmpty(info.UserType, userType)
	}
	plan := s.fetchPlanName(callbackID, site, oauthTok)
	uid = firstNonEmpty(uid, randomUUID())
	label := firstNonEmpty(name, email, uid)
	exp := now.Add(7 * 24 * time.Hour).UTC()

	doc := CredentialFile{
		Type:                   site.ProviderID,
		Provider:               site.ProviderID,
		OAuthProvider:          site.ProviderID,
		AuthKind:               "pat",
		AuthMode:               "pat",
		Region:                 site.ID,
		AccountID:              site.ProviderID + "-" + uid,
		UID:                    uid,
		QoderAccountID:         uid,
		QoderUserType:          firstNonEmpty(userType, "personal_standard"),
		Name:                   label,
		DisplayName:            label,
		Label:                  label,
		Email:                  email,
		Origin:                 site.OpenAPIBase,
		Token:                  oauthTok,
		PersonalToken:          pat,
		RefreshToken:           refreshTok,
		MachineID:              DeriveMachineID(FingerprintSeed(uid, pat)),
		PlanName:               plan,
		ExpiresAt:              exp.Format(time.RFC3339),
		LastRefresh:            now.UTC().Format(time.RFC3339),
		UpdatedAt:              now.UTC().Format(time.RFC3339),
		RefreshIntervalSeconds: RefreshLeadSeconds,
	}
	fileName := fmt.Sprintf("%s-%s.json", site.ProviderID, uid)
	return doc, fileName, nil
}

func (s *Service) fetchUserInfo(callbackID string, site SiteProfile, token string) (userInfoData, error) {
	h := http.Header{
		"Authorization": {"Bearer " + token},
		"Accept":        {"application/json"},
	}
	var resp pluginapi.HTTPResponse
	var err error
	for _, base := range site.openAPICandidates() {
		resp, err = s.doHTTP(callbackID, http.MethodGet, base+userInfoPath, h, nil)
		if err == nil && resp.StatusCode < 500 && !isRegionOrHostNotFound(resp.StatusCode, resp.Body) {
			break
		}
	}
	if err != nil {
		return userInfoData{}, err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return userInfoData{}, fault("invalid_auth", fmt.Sprintf("cpa-qoder: userinfo rejected auth (HTTP %d)", resp.StatusCode), resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return userInfoData{}, fault("upstream_error", fmt.Sprintf("cpa-qoder: userinfo returned HTTP %d", resp.StatusCode), resp.StatusCode)
	}
	var raw map[string]any
	if json.Unmarshal(resp.Body, &raw) != nil || raw == nil {
		return userInfoData{}, fault("upstream_error", "cpa-qoder: malformed userinfo JSON", http.StatusBadGateway)
	}
	if d, ok := raw["data"].(map[string]any); ok && d != nil {
		raw = d
	}
	return userInfoData{
		UserID:   firstNonEmpty(asString(raw["userId"]), asString(raw["id"]), asString(raw["uid"])),
		Name:     firstNonEmpty(asString(raw["name"]), asString(raw["nickname"])),
		Email:    strings.ToLower(strings.TrimSpace(asString(raw["email"]))),
		UserType: firstNonEmpty(asString(raw["userType"]), "personal_standard"),
		OrgID:    asString(raw["organization_id"]),
		OrgName:  asString(raw["organization_name"]),
	}, nil
}

func (s *Service) fetchPlanName(callbackID string, site SiteProfile, token string) string {
	h := http.Header{
		"Authorization": {"Bearer " + token},
		"Accept":        {"application/json"},
	}
	for _, base := range site.openAPICandidates() {
		resp, err := s.doHTTP(callbackID, http.MethodGet, base+userPlanPath, h, nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var raw map[string]any
		if json.Unmarshal(resp.Body, &raw) != nil || raw == nil {
			continue
		}
		if name := firstNonEmpty(asString(raw["plan_tier_name"]), asString(raw["planName"])); name != "" {
			return name
		}
	}
	return ""
}

func (s *Service) parseAuth(req pluginapi.AuthParseRequest) (pluginapi.AuthParseResponse, error) {
	var doc CredentialFile
	if len(req.RawJSON) == 0 || json.Unmarshal(req.RawJSON, &doc) != nil {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	if !isStrictlyOwnedByQoder(doc, req.FileName, req.Provider) {
		return pluginapi.AuthParseResponse{Handled: false}, nil
	}
	cred, err := s.resolveCredential(req.RawJSON, req.Provider)
	if err != nil {
		return pluginapi.AuthParseResponse{}, err
	}
	nextRefresh := time.Time{}
	if !cred.ExpiresAt.IsZero() {
		nextRefresh = cred.ExpiresAt.Add(-time.Duration(RefreshLeadSeconds) * time.Second)
	}
	fileName := firstNonEmpty(req.FileName, fmt.Sprintf("%s-%s.json", cred.Provider, cred.UID))
	return pluginapi.AuthParseResponse{
		Handled: true,
		Auth: pluginapi.AuthData{
			Provider:         cred.Provider,
			ID:               fileName,
			FileName:         fileName,
			Label:            cred.Label,
			Disabled:         doc.Disabled,
			ProxyURL:         doc.ProxyURL,
			StorageJSON:      req.RawJSON,
			NextRefreshAfter: nextRefresh,
		},
	}, nil
}

func (s *Service) refreshAuth(req pluginapi.AuthRefreshRequest, callbackID string) (pluginapi.AuthRefreshResponse, error) {
	var doc CredentialFile
	if len(req.StorageJSON) == 0 || json.Unmarshal(req.StorageJSON, &doc) != nil {
		return pluginapi.AuthRefreshResponse{}, fault("invalid_auth", "cpa-qoder: invalid credential JSON", http.StatusBadRequest)
	}
	cred, err := s.resolveCredential(req.StorageJSON, req.AuthProvider)
	if err != nil {
		return pluginapi.AuthRefreshResponse{}, err
	}

	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	now := s.now()
	rtKey := cred.Provider + ":" + firstNonEmpty(cred.RefreshToken, cred.PersonalToken, cred.Token)
	s.mu.Lock()
	for k, v := range s.spent {
		if now.Sub(v.CreatedAt) > spentRefreshTTL {
			delete(s.spent, k)
		}
	}
	if prev, ok := s.spent[rtKey]; ok {
		s.mu.Unlock()
		return prev.Result, nil
	}
	s.mu.Unlock()

	var newTok, newRefresh string
	var newExp time.Time
	refreshed := false

	switch {
	case strings.HasPrefix(cred.RefreshToken, "drt-"):
		payload, _ := json.Marshal(map[string]any{
			"refresh_token": cred.RefreshToken,
			"client_id":     OAuthClientID,
			"machine_id":    cred.MachineID,
		})
		h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}
		if resp, rErr := s.doHTTP(callbackID, http.MethodPost, cred.Site.OpenAPIBase+deviceTokenRefreshPath, h, payload); rErr == nil && resp.StatusCode == http.StatusOK {
			var p struct {
				Token        string `json:"token"`
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
				ExpiresIn    int64  `json:"expires_in"`
			}
			if json.Unmarshal(resp.Body, &p) == nil {
				newTok = firstNonEmpty(p.Token, p.AccessToken)
				newRefresh = strings.TrimSpace(p.RefreshToken)
				if p.ExpiresIn > 0 {
					newExp = now.Add(time.Duration(p.ExpiresIn) * time.Second).UTC()
				}
				if newTok != "" {
					refreshed = true
				}
			}
		}
	case cred.PersonalToken != "" || strings.HasPrefix(cred.Token, "pt-") || strings.HasPrefix(cred.RefreshToken, "jrt-"):
		srcTok := firstNonEmpty(cred.PersonalToken, cred.RefreshToken, cred.Token)
		seed := FingerprintSeed(cred.UID, srcTok)
		jt, jtErr := s.exchangeJobToken(callbackID, cred.Site, srcTok, DeriveMachineID(seed), DeriveMachineToken(seed), DeriveMachineType(seed), now)
		if jtErr != nil {
			return pluginapi.AuthRefreshResponse{}, jtErr
		}
		newTok = asString(jt["securityOauthToken"])
		newRefresh = asString(jt["refreshToken"])
		if newTok != "" {
			refreshed = true
			newExp = now.Add(7 * 24 * time.Hour).UTC()
		}
	}

	if !refreshed {
		// Device token keepalive check via /api/v1/userinfo
		if _, uiErr := s.fetchUserInfo(callbackID, cred.Site, cred.Token); uiErr != nil {
			return pluginapi.AuthRefreshResponse{}, uiErr
		}
		newExp = now.Add(24 * time.Hour).UTC()
		fileName := fmt.Sprintf("%s-%s.json", cred.Provider, cred.UID)
		nextRefresh := newExp.Add(-time.Duration(RefreshLeadSeconds) * time.Second)
		return pluginapi.AuthRefreshResponse{
			Auth: pluginapi.AuthData{
				Provider:         cred.Provider,
				ID:               fileName,
				FileName:         fileName,
				Label:            cred.Label,
				Disabled:         doc.Disabled,
				ProxyURL:         doc.ProxyURL,
				StorageJSON:      req.StorageJSON,
				NextRefreshAfter: nextRefresh,
			},
			NextRefreshAfter: nextRefresh,
		}, nil
	}

	if newExp.IsZero() {
		newExp = now.Add(7 * 24 * time.Hour).UTC()
	}
	if strings.HasPrefix(newTok, "dt-") {
		doc.DeviceToken = newTok
		doc.Token = ""
	} else {
		doc.Token = newTok
	}
	if newRefresh != "" {
		doc.RefreshToken = newRefresh
	}
	doc.ExpiresAt = newExp.Format(time.RFC3339)
	doc.LastRefresh = now.UTC().Format(time.RFC3339)
	doc.UpdatedAt = now.UTC().Format(time.RFC3339)
	doc.RefreshIntervalSeconds = RefreshLeadSeconds
	// Always preserve machine_token / machine_type / machine_code (anti-regression from freetier2api-plugin)
	if cred.MachineToken != "" {
		doc.MachineToken = cred.MachineToken
	}
	if cred.MachineType != "" {
		doc.MachineType = cred.MachineType
	}
	if cred.MachineCode != "" {
		doc.MachineCode = cred.MachineCode
	}

	updatedBytes, _ := json.MarshalIndent(doc, "", "  ")
	fileName := fmt.Sprintf("%s-%s.json", cred.Provider, cred.UID)
	nextRefresh := newExp.Add(-time.Duration(RefreshLeadSeconds) * time.Second)
	res := pluginapi.AuthRefreshResponse{
		Auth: pluginapi.AuthData{
			Provider:         cred.Provider,
			ID:               fileName,
			FileName:         fileName,
			Label:            cred.Label,
			Disabled:         doc.Disabled,
			ProxyURL:         doc.ProxyURL,
			StorageJSON:      updatedBytes,
			NextRefreshAfter: nextRefresh,
		},
		NextRefreshAfter: nextRefresh,
	}

	s.mu.Lock()
	s.spent[rtKey] = spentRefresh{Result: res, CreatedAt: now}
	s.mu.Unlock()
	s.invalidateCosySession(cred)
	return res, nil
}
