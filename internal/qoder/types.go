package qoder

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"
)

const (
	PluginID         = "cpa-qoder"
	PluginName       = "CPA Qoder"
	PluginAuthor     = "thelazylancer"
	PluginGitHubRepo = "https://github.com/thelazylancer/cpa-qoder"

	ProviderIntl     = "qoder-intl"
	ProviderIntlName = "Qoder Global"
	ProviderCN       = "qoder"
	ProviderCNName   = "Qoder (CN)"

	OAuthClientID = "e883ade2-e6e3-4d6d-adf7-f92ceff5fdcb"

	ChatPathWithQuery   = "/algo/api/v2/service/pro/sse/agent_chat_generation?FetchKeys=llm_model_result&AgentId=agent_common&Encode=1"
	ModelsPathWithQuery = "/algo/api/v2/model/list?Encode=1"
	ModelsV3Path        = "/qsvr/api/v3/model/list?categories=qcode"
	QueueFinishPath     = "/algo/api/v2/service/ask/finish?Encode=1"
	QueueStatusPath     = "/algo/api/v2/service/ask/queue/status"
	ChatPathSig         = "/api/v2/service/pro/sse/agent_chat_generation"
	ModelsPathSig       = "/api/v2/model/list"
	QueueFinishPathSig  = "/api/v2/service/ask/finish"
	QueueStatusPathSig  = "/api/v2/service/ask/queue/status"

	RefreshLeadSeconds = 600

	ManagementBasePath = "/v0/management/plugins/" + PluginID
	ResourceBasePath   = "/v0/resource/plugins/" + PluginID
)

// RPC invokes a host callback method exposed by CLIProxyAPI.
type RPC func(method string, payload any) (json.RawMessage, error)

// SiteProfile describes a Qoder regional deployment (Global or CN).
type SiteProfile struct {
	ID                string
	Label             string
	ProviderID        string
	ProviderName      string
	DeviceLoginBase   string
	OpenAPIBase       string
	OpenAPIFallbacks  []string
	ChatGateways      []string
	ModelListGateways []string
	JobTokenURL       string
}

func (p SiteProfile) openAPICandidates() []string {
	out := make([]string, 0, 1+len(p.OpenAPIFallbacks))
	seen := map[string]bool{}
	add := func(raw string) {
		b := strings.TrimRight(strings.TrimSpace(raw), "/")
		if b != "" && !seen[b] {
			seen[b] = true
			out = append(out, b)
		}
	}
	add(p.OpenAPIBase)
	for _, fb := range p.OpenAPIFallbacks {
		add(fb)
	}
	return out
}

var (
	// SiteIntl is the primary default profile (Qoder Global).
	// Prioritizes openapi.qoder.sh / api3.qoder.sh / api2.qoder.sh because api.qoder.sh
	// can return HTTP 404 "Region Not Found" depending on account/edge routing.
	SiteIntl = SiteProfile{
		ID:                "global",
		Label:             "Global",
		ProviderID:        ProviderIntl,
		ProviderName:      ProviderIntlName,
		DeviceLoginBase:   "https://qoder.com/device/selectAccounts",
		OpenAPIBase:       "https://openapi.qoder.sh",
		OpenAPIFallbacks:  []string{"https://api.qoder.sh"},
		ChatGateways:      []string{"https://api3.qoder.sh", "https://api2.qoder.sh", "https://api.qoder.sh", "https://api1.qoder.sh"},
		ModelListGateways: []string{"https://api2.qoder.sh", "https://api3.qoder.sh", "https://api.qoder.sh"},
		JobTokenURL:       "https://center.qoder.sh/algo/api/v3/user/jobToken?Encode=1",
	}
	SiteCN = SiteProfile{
		ID:                "cn",
		Label:             "CN",
		ProviderID:        ProviderCN,
		ProviderName:      ProviderCNName,
		DeviceLoginBase:   "https://qoder.com.cn/device/selectAccounts",
		OpenAPIBase:       "https://openapi.qoder.com.cn",
		OpenAPIFallbacks:  []string{"https://gateway.qoder.com.cn"},
		ChatGateways:      []string{"https://gateway.qoder.com.cn"},
		ModelListGateways: []string{"https://gateway.qoder.com.cn"},
		JobTokenURL:       "https://gateway.qoder.com.cn/algo/api/v3/user/jobToken?Encode=1",
	}
)

// SupportedProviders returns registered OAuth provider identifiers (International first).
func SupportedProviders() []string {
	return []string{ProviderIntl, ProviderCN}
}

// SiteForProvider resolves a SiteProfile from a provider or region identifier.
func SiteForProvider(id string) (SiteProfile, bool) {
	switch strings.ToLower(strings.TrimSpace(id)) {
	case ProviderIntl, "qoderglobal", "qoder-global", "qoder-i", "global", "intl":
		return SiteIntl, true
	case ProviderCN, "qodercn", "qoder-cn", "cn":
		return SiteCN, true
	default:
		return SiteProfile{}, false
	}
}

// SiteForOrigin resolves a SiteProfile from an upstream gateway/OpenAPI URL.
func SiteForOrigin(origin string) (SiteProfile, bool) {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil || u.Hostname() == "" {
		return SiteProfile{}, false
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "qoder.sh" || strings.HasSuffix(host, ".qoder.sh") ||
		host == "qoder.com" || strings.HasSuffix(host, ".qoder.com"):
		return SiteIntl, true
	case host == "qoder.com.cn" || strings.HasSuffix(host, ".qoder.com.cn"):
		return SiteCN, true
	default:
		return SiteProfile{}, false
	}
}

// HostPolicy validates upstream URLs against SSRF and untrusted hosts.
type HostPolicy struct {
	Allow    []string
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
}

func isRegionOrHostNotFound(status int, body []byte) bool {
	if status != http.StatusNotFound {
		return false
	}
	low := strings.ToLower(string(body))
	return strings.Contains(low, "region not found") || strings.Contains(low, "404 page not found")
}

func isOfficialQoderHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, suf := range []string{"qoder.sh", "qoder.com", "qoder.com.cn"} {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

func isPrivateOrLocalIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// ValidateHTTPSBase ensures a URL uses HTTPS, matches trusted hosts, and rejects private/loopback IPs.
func (p HostPolicy) ValidateHTTPSBase(ctx context.Context, raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: upstream URL must be valid HTTPS", http.StatusBadRequest)
	}
	if u.User != nil {
		return "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: upstream URL must not contain userinfo", http.StatusBadRequest)
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		return "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: IP literals are not allowed as upstream host", http.StatusBadRequest)
	}
	allowed := isOfficialQoderHost(host)
	if !allowed {
		for _, extra := range p.Allow {
			if strings.EqualFold(strings.TrimSpace(extra), host) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: untrusted upstream host: "+host, http.StatusForbidden)
	}
	if p.LookupIP != nil {
		ips, err := p.LookupIP(ctx, host)
		if err == nil {
			for _, ip := range ips {
				if isPrivateOrLocalIP(ip) {
					return "", fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: upstream host resolved to private IP", http.StatusForbidden)
				}
			}
		}
	}
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func fault(code, msg string, status int) *pluginabi.Error {
	return &pluginabi.Error{Code: code, Message: msg, HTTPStatus: status}
}

func asABIError(err error) *pluginabi.Error {
	if err == nil {
		return nil
	}
	var abiErr *pluginabi.Error
	if errors.As(err, &abiErr) && abiErr != nil {
		return abiErr
	}
	return &pluginabi.Error{
		Code:       "upstream_error",
		Message:    err.Error(),
		HTTPStatus: http.StatusBadGateway,
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func (s *Service) doHTTP(callbackID, method, target string, headers http.Header, body []byte) (pluginapi.HTTPResponse, error) {
	var out pluginapi.HTTPResponse
	if s.RPC == nil {
		return out, fault("transport_error", "cpa-qoder: host HTTP callback unavailable", http.StatusServiceUnavailable)
	}
	raw, err := s.RPC(pluginabi.MethodHostHTTPDo, map[string]any{
		"host_callback_id": callbackID,
		"request": pluginapi.HTTPRequest{
			Method:  method,
			URL:     target,
			Headers: headers,
			Body:    body,
		},
	})
	if err != nil {
		return out, classifyTransportError(err)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fault("upstream_error", "cpa-qoder: invalid host HTTP response", http.StatusBadGateway)
	}
	return out, nil
}

func classifyTransportError(err error) *pluginabi.Error {
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "context canceled"),
		strings.Contains(text, "client closed"),
		strings.Contains(text, "client disconnected"),
		strings.Contains(text, "broken pipe"),
		strings.Contains(text, "connection reset"):
		return fault("client_closed", "cpa-qoder: caller closed request", 499)
	case strings.Contains(text, "deadline exceeded"),
		strings.Contains(text, "timeout"),
		strings.Contains(text, "timed out"):
		return &pluginabi.Error{
			Code:       "upstream_timeout",
			Message:    "cpa-qoder: upstream request timed out",
			HTTPStatus: http.StatusGatewayTimeout,
			Retryable:  true,
		}
	default:
		return &pluginabi.Error{
			Code:       "transport_error",
			Message:    "cpa-qoder: upstream transport error: " + err.Error(),
			HTTPStatus: http.StatusBadGateway,
			Retryable:  true,
		}
	}
}
