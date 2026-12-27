package qoder

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"gopkg.in/yaml.v3"
)

const runtimeConfigFileName = "cpa-qoder.config.json"

// YAMLConfig holds static settings declared under plugins.configs.cpa-qoder in CPA config.yaml.
type YAMLConfig struct {
	ModelPrefix               string            `yaml:"model_prefix"`
	AllowedHosts              []string          `yaml:"allowed_hosts"`
	ModelAliases              map[string]string `yaml:"model_aliases"`
	DisabledModels            []string          `yaml:"disabled_models"`
	FallbackEnabled           *bool             `yaml:"fallback_enabled"`
	FallbackModels            []string          `yaml:"fallback_models"`
	ModelEfforts              map[string]string `yaml:"model_efforts"`
	IdentityGuard             *bool             `yaml:"identity_guard"`
	DeepSeekReasoningBackfill *bool             `yaml:"deepseek_reasoning_backfill"`
	CosyProfile               string            `yaml:"cosy_profile"`
	QueueProtocol             *bool             `yaml:"queue_protocol"`
	MergeSystemMessages       *bool             `yaml:"merge_system_messages"`
	ToolResultKeepChars       *int              `yaml:"tool_result_keep_chars"`
	ToolResultProtectTail     *int              `yaml:"tool_result_protect_tail"`
	MaxBodyMB                 *int              `yaml:"max_body_mb"`
	QueueMaxWaits             *int              `yaml:"queue_max_waits"`
	DesktopVersion            string            `yaml:"desktop_version"`
	MachineToken              string            `yaml:"machine_token"`
	MachineType               string            `yaml:"machine_type"`
	MachineCode               string            `yaml:"machine_code"`
}

// AccountPolicy allows overriding routing & device identity settings per account.
type AccountPolicy struct {
	FallbackEnabled *bool  `json:"fallback_enabled,omitempty"`
	MachineToken    string `json:"machine_token,omitempty"`
	MachineType     string `json:"machine_type,omitempty"`
	MachineCode     string `json:"machine_code,omitempty"`
}

// RuntimeConfig holds mutable settings configurable via the CPAMP panel and persisted to disk.
type RuntimeConfig struct {
	ModelPrefix               string                   `json:"model_prefix"`
	AllowedHosts              []string                 `json:"allowed_hosts"`
	ModelAliases              map[string]string        `json:"model_aliases"`
	DisabledModels            []string                 `json:"disabled_models"`
	FallbackEnabled           bool                     `json:"fallback_enabled"`
	FallbackModels            []string                 `json:"fallback_models"`
	ModelEfforts              map[string]string        `json:"model_efforts"`
	IdentityGuard             bool                     `json:"identity_guard"`
	DeepSeekReasoningBackfill bool                     `json:"deepseek_reasoning_backfill"`
	CosyProfile               string                   `json:"cosy_profile"`
	QueueProtocol             bool                     `json:"queue_protocol"`
	MergeSystemMessages       bool                     `json:"merge_system_messages"`
	ToolResultKeepChars       int                      `json:"tool_result_keep_chars"`
	ToolResultProtectTail     int                      `json:"tool_result_protect_tail"`
	MaxBodyMB                 int                      `json:"max_body_mb"`
	QueueMaxWaits             int                      `json:"queue_max_waits"`
	DesktopVersion            string                   `json:"desktop_version"`
	MachineToken              string                   `json:"machine_token,omitempty"`
	MachineType               string                   `json:"machine_type,omitempty"`
	MachineCode               string                   `json:"machine_code,omitempty"`
	AccountOverrides          map[string]AccountPolicy `json:"account_overrides,omitempty"`
}

// DefaultRuntimeConfig returns production-hardened defaults aligned with Qoder desktop 0.6.12.
func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		ModelPrefix:               "",
		AllowedHosts:              []string{},
		ModelAliases:              map[string]string{},
		DisabledModels:            []string{},
		FallbackEnabled:           false,
		FallbackModels:            []string{},
		ModelEfforts:              map[string]string{},
		IdentityGuard:             true,
		DeepSeekReasoningBackfill: true,
		CosyProfile:               "app",
		QueueProtocol:             true,
		MergeSystemMessages:       true,
		ToolResultKeepChars:       3000,
		ToolResultProtectTail:     3,
		MaxBodyMB:                 29,
		QueueMaxWaits:             2,
		DesktopVersion:            "0.6.12",
		AccountOverrides:          map[string]AccountPolicy{},
	}
}

func normalizeRuntimeConfig(cfg RuntimeConfig) RuntimeConfig {
	cfg.ModelPrefix = strings.Trim(strings.TrimSpace(cfg.ModelPrefix), "/")
	if cfg.AllowedHosts == nil {
		cfg.AllowedHosts = []string{}
	}
	cleanAliases := make(map[string]string, len(cfg.ModelAliases))
	for alias, target := range cfg.ModelAliases {
		a := strings.TrimSpace(alias)
		t := strings.TrimSpace(target)
		if a != "" && t != "" && a != t {
			cleanAliases[a] = t
		}
	}
	cfg.ModelAliases = cleanAliases

	seenDis := map[string]bool{}
	cleanDis := make([]string, 0, len(cfg.DisabledModels))
	for _, m := range cfg.DisabledModels {
		m = strings.TrimSpace(m)
		if m != "" && !seenDis[m] {
			seenDis[m] = true
			cleanDis = append(cleanDis, m)
		}
	}
	cfg.DisabledModels = cleanDis

	seenFB := map[string]bool{}
	cleanFB := make([]string, 0, len(cfg.FallbackModels))
	for _, m := range cfg.FallbackModels {
		m = strings.TrimSpace(m)
		if m != "" && !seenFB[m] {
			seenFB[m] = true
			cleanFB = append(cleanFB, m)
		}
	}
	cfg.FallbackModels = cleanFB

	cleanEfforts := make(map[string]string, len(cfg.ModelEfforts))
	for k, v := range cfg.ModelEfforts {
		k = strings.TrimSpace(k)
		v = strings.ToLower(strings.TrimSpace(v))
		if k != "" && isValidEffort(v) {
			cleanEfforts[k] = v
		}
	}
	cfg.ModelEfforts = cleanEfforts

	if strings.EqualFold(strings.TrimSpace(cfg.CosyProfile), "cli") || strings.EqualFold(strings.TrimSpace(cfg.CosyProfile), "legacy") {
		cfg.CosyProfile = "cli"
	} else {
		cfg.CosyProfile = "app"
	}
	if cfg.ToolResultKeepChars < 0 {
		cfg.ToolResultKeepChars = 0
	} else if cfg.ToolResultKeepChars > 50000 {
		cfg.ToolResultKeepChars = 50000
	}
	if cfg.ToolResultProtectTail < 0 {
		cfg.ToolResultProtectTail = 0
	} else if cfg.ToolResultProtectTail > 20 {
		cfg.ToolResultProtectTail = 20
	}
	if cfg.MaxBodyMB <= 0 {
		cfg.MaxBodyMB = 29
	} else if cfg.MaxBodyMB > 100 {
		cfg.MaxBodyMB = 100
	}
	if cfg.QueueMaxWaits < 0 {
		cfg.QueueMaxWaits = 0
	} else if cfg.QueueMaxWaits > 5 {
		cfg.QueueMaxWaits = 5
	}
	cfg.DesktopVersion = firstNonEmpty(cfg.DesktopVersion, "0.6.12")
	cfg.MachineToken = strings.TrimSpace(cfg.MachineToken)
	cfg.MachineType = strings.TrimSpace(cfg.MachineType)
	cfg.MachineCode = strings.TrimSpace(cfg.MachineCode)

	cleanOverrides := make(map[string]AccountPolicy, len(cfg.AccountOverrides))
	for k, ov := range cfg.AccountOverrides {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		ov.MachineToken = strings.TrimSpace(ov.MachineToken)
		ov.MachineType = strings.TrimSpace(ov.MachineType)
		ov.MachineCode = strings.TrimSpace(ov.MachineCode)
		if ov.FallbackEnabled == nil && ov.MachineToken == "" && ov.MachineType == "" && ov.MachineCode == "" {
			continue
		}
		cleanOverrides[k] = ov
	}
	cfg.AccountOverrides = cleanOverrides
	return cfg
}

func isValidEffort(e string) bool {
	switch e {
	case "none", "low", "medium", "high", "xhigh", "max":
		return true
	default:
		return false
	}
}

func parseYAMLConfig(raw []byte) (RuntimeConfig, error) {
	cfg := DefaultRuntimeConfig()
	if len(raw) == 0 {
		return cfg, nil
	}
	var y YAMLConfig
	if err := yaml.Unmarshal(raw, &y); err != nil {
		return cfg, fault(pluginabi.ErrorCodeRequestScoped, "cpa-qoder: invalid config YAML", http.StatusBadRequest)
	}
	cfg.ModelPrefix = y.ModelPrefix
	cfg.AllowedHosts = append([]string(nil), y.AllowedHosts...)
	if len(y.ModelAliases) > 0 {
		cfg.ModelAliases = y.ModelAliases
	}
	if len(y.DisabledModels) > 0 {
		cfg.DisabledModels = y.DisabledModels
	}
	if y.FallbackEnabled != nil {
		cfg.FallbackEnabled = *y.FallbackEnabled
	}
	if len(y.FallbackModels) > 0 {
		cfg.FallbackModels = y.FallbackModels
	}
	if len(y.ModelEfforts) > 0 {
		cfg.ModelEfforts = y.ModelEfforts
	}
	if y.IdentityGuard != nil {
		cfg.IdentityGuard = *y.IdentityGuard
	}
	if y.DeepSeekReasoningBackfill != nil {
		cfg.DeepSeekReasoningBackfill = *y.DeepSeekReasoningBackfill
	}
	if y.CosyProfile != "" {
		cfg.CosyProfile = y.CosyProfile
	}
	if y.QueueProtocol != nil {
		cfg.QueueProtocol = *y.QueueProtocol
	}
	if y.MergeSystemMessages != nil {
		cfg.MergeSystemMessages = *y.MergeSystemMessages
	}
	if y.ToolResultKeepChars != nil {
		cfg.ToolResultKeepChars = *y.ToolResultKeepChars
	}
	if y.ToolResultProtectTail != nil {
		cfg.ToolResultProtectTail = *y.ToolResultProtectTail
	}
	if y.MaxBodyMB != nil {
		cfg.MaxBodyMB = *y.MaxBodyMB
	}
	if y.QueueMaxWaits != nil {
		cfg.QueueMaxWaits = *y.QueueMaxWaits
	}
	if y.DesktopVersion != "" {
		cfg.DesktopVersion = y.DesktopVersion
	}
	cfg.MachineToken = y.MachineToken
	cfg.MachineType = y.MachineType
	cfg.MachineCode = y.MachineCode
	return normalizeRuntimeConfig(cfg), nil
}

func (s *Service) runtimeConfigPath() string {
	s.mu.Lock()
	dir := s.hostAuthDir
	s.mu.Unlock()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, runtimeConfigFileName)
}

func (s *Service) loadRuntimeConfigFromDisk() {
	p := s.runtimeConfigPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var disk RuntimeConfig
	if json.Unmarshal(raw, &disk) != nil {
		return
	}
	disk = normalizeRuntimeConfig(disk)
	s.mu.Lock()
	s.cfg = disk
	s.policy.Allow = append([]string(nil), disk.AllowedHosts...)
	s.modelCache = map[string]cachedCatalog{}
	s.mu.Unlock()
}

func (s *Service) saveRuntimeConfig(cfg RuntimeConfig) error {
	cfg = normalizeRuntimeConfig(cfg)
	s.mu.Lock()
	s.cfg = cfg
	s.policy.Allow = append([]string(nil), cfg.AllowedHosts...)
	s.modelCache = map[string]cachedCatalog{}
	dir := s.hostAuthDir
	s.mu.Unlock()

	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(dir, runtimeConfigFileName)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func (s *Service) getConfig() RuntimeConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.cfg
	cp.AllowedHosts = append([]string(nil), s.cfg.AllowedHosts...)
	cp.DisabledModels = append([]string(nil), s.cfg.DisabledModels...)
	cp.FallbackModels = append([]string(nil), s.cfg.FallbackModels...)
	cp.ModelAliases = make(map[string]string, len(s.cfg.ModelAliases))
	for k, v := range s.cfg.ModelAliases {
		cp.ModelAliases[k] = v
	}
	cp.ModelEfforts = make(map[string]string, len(s.cfg.ModelEfforts))
	for k, v := range s.cfg.ModelEfforts {
		cp.ModelEfforts[k] = v
	}
	cp.AccountOverrides = make(map[string]AccountPolicy, len(s.cfg.AccountOverrides))
	for k, v := range s.cfg.AccountOverrides {
		cp.AccountOverrides[k] = v
	}
	return cp
}

func (cfg RuntimeConfig) effectiveFallbackEnabled(accountKey string) bool {
	if ov, ok := cfg.AccountOverrides[accountKey]; ok && ov.FallbackEnabled != nil {
		return *ov.FallbackEnabled
	}
	return cfg.FallbackEnabled
}

// MachineIdentity represents a desktop runtime-info identity pair used for campaigns/check-in.
type MachineIdentity struct {
	Token   string
	Type    string
	Code    string
	Version string
}

func (m MachineIdentity) Native() bool {
	return m.Token != "" && m.Type != ""
}

// resolveCampaignIdentity picks credential fields -> per-account override -> global config.
// If only half of a token/type pair is supplied, it returns empty identity rather than sending malformed headers.
func (cfg RuntimeConfig) resolveCampaignIdentity(cred ResolvedCredential) MachineIdentity {
	id := MachineIdentity{Version: firstNonEmpty(cfg.DesktopVersion, "0.6.12")}
	ov := cfg.AccountOverrides[cred.accountKey()]
	id.Token = firstNonEmpty(cred.MachineToken, ov.MachineToken, cfg.MachineToken)
	id.Type = firstNonEmpty(cred.MachineType, ov.MachineType, cfg.MachineType)
	id.Code = firstNonEmpty(cred.MachineCode, ov.MachineCode, cfg.MachineCode)
	if !id.Native() {
		return MachineIdentity{Version: id.Version}
	}
	return id
}
