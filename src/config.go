package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// UpstreamConfig describes a named upstream SOCKS5 or HTTP proxy policy.
type UpstreamConfig struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Type      string `json:"type"` // "socks5" or "http"
	Server    string `json:"server"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	UDP       bool   `json:"udp"`
	BlockQUIC bool   `json:"block_quic"`
}

// FolderRule represents a directory bound to a specific upstream proxy policy.
type FolderRule struct {
	Path       string `json:"path"`
	Enabled    bool   `json:"enabled"`
	UpstreamID string `json:"upstream_id"`
}

// FolderStat holds runtime inspection info for a folder or single .exe rule.
type FolderStat struct {
	Path      string `json:"path"`
	Exists    bool   `json:"exists"`
	IsFile    bool   `json:"isFile,omitempty"`
	ExeCount  int    `json:"exeCount"`
	Truncated bool   `json:"truncated"`
}

// Settings holds persisted application preferences (settings.json).
type Settings struct {
	Upstreams     []UpstreamConfig `json:"upstreams"`
	LocalDNS      []string         `json:"local_dns"`
	AutoStartCore bool             `json:"auto_start_core"`
	UIPort        int              `json:"ui_port"`
	Folders       []FolderRule     `json:"folders"`

	// Migration-only fields for reading legacy v1 single-upstream settings.json.
	LegacyUpstream  *UpstreamConfig `json:"upstream,omitempty"`
	LegacyBlockQUIC *bool           `json:"block_quic,omitempty"`
}

var reservedPolicyNames = map[string]bool{
	"direct":      true,
	"reject":      true,
	"reject-drop": true,
	"pass":        true,
	"compatible":  true,
}

// DefaultSettings returns generic defaults using local system DNS.
func DefaultSettings() Settings {
	return Settings{
		Upstreams: []UpstreamConfig{
			{
				ID:        "default",
				Name:      "默认代理",
				Type:      "socks5",
				Server:    "127.0.0.1",
				Port:      1080,
				UDP:       true,
				BlockQUIC: true,
			},
		},
		LocalDNS:      []string{},
		AutoStartCore: false,
		UIPort:        17891,
		Folders:       []FolderRule{},
	}
}

// FindUpstream locates an upstream policy by ID.
func FindUpstream(s Settings, id string) (UpstreamConfig, bool) {
	for _, u := range s.Upstreams {
		if u.ID == id {
			return u, true
		}
	}
	return UpstreamConfig{}, false
}

// NormalizeSettings cleans, migrates legacy v1 settings, and fills defaults.
func NormalizeSettings(s Settings) Settings {
	d := DefaultSettings()

	// Migrate legacy single-upstream schema seamlessly.
	if len(s.Upstreams) == 0 {
		if s.LegacyUpstream != nil {
			u := *s.LegacyUpstream
			u.ID = "default"
			u.Name = "默认代理"
			if s.LegacyBlockQUIC != nil {
				u.BlockQUIC = *s.LegacyBlockQUIC
			} else {
				u.BlockQUIC = true
			}
			s.Upstreams = []UpstreamConfig{u}
		} else {
			s.Upstreams = append([]UpstreamConfig(nil), d.Upstreams...)
		}
	}
	s.LegacyUpstream = nil
	s.LegacyBlockQUIC = nil

	// Normalize each upstream policy and ensure unique IDs.
	cleanUpstreams := make([]UpstreamConfig, 0, len(s.Upstreams))
	seenIDs := make(map[string]bool)
	nextID := 1
	for _, u := range s.Upstreams {
		u.ID = strings.TrimSpace(u.ID)
		if u.ID == "" || seenIDs[u.ID] {
			for {
				cand := fmt.Sprintf("up-%d", nextID)
				nextID++
				if !seenIDs[cand] {
					u.ID = cand
					break
				}
			}
		}
		seenIDs[u.ID] = true

		u.Type = strings.ToLower(strings.TrimSpace(u.Type))
		if u.Type != "socks5" && u.Type != "http" {
			u.Type = "socks5"
		}
		u.Server = strings.TrimSpace(u.Server)
		if u.Server == "" {
			u.Server = "127.0.0.1"
		}
		if u.Port <= 0 || u.Port > 65535 {
			u.Port = 1080
		}
		u.Username = strings.TrimSpace(u.Username)
		u.Name = strings.TrimSpace(u.Name)
		if u.Name == "" {
			u.Name = fmt.Sprintf("代理-%d", u.Port)
		}
		cleanUpstreams = append(cleanUpstreams, u)
	}
	s.Upstreams = cleanUpstreams

	cleanDNS := make([]string, 0, len(s.LocalDNS))
	seenDNS := make(map[string]bool)
	for _, entry := range s.LocalDNS {
		entry = strings.TrimSpace(entry)
		if entry == "" || seenDNS[entry] {
			continue
		}
		seenDNS[entry] = true
		cleanDNS = append(cleanDNS, entry)
	}
	s.LocalDNS = cleanDNS

	if s.UIPort <= 0 || s.UIPort > 65535 {
		s.UIPort = d.UIPort
	}

	defaultUpstreamID := s.Upstreams[0].ID
	cleanFolders := make([]FolderRule, 0, len(s.Folders))
	seenFolders := make(map[string]bool)
	for _, f := range s.Folders {
		p := NormalizeFolderPath(f.Path)
		if p == "" {
			continue
		}
		key := strings.ToLower(p)
		if seenFolders[key] {
			continue
		}
		seenFolders[key] = true
		upID := strings.TrimSpace(f.UpstreamID)
		if upID == "" || !seenIDs[upID] {
			upID = defaultUpstreamID
		}
		cleanFolders = append(cleanFolders, FolderRule{
			Path:       p,
			Enabled:    f.Enabled,
			UpstreamID: upID,
		})
	}
	s.Folders = cleanFolders
	return s
}

// ValidateSettings checks required fields before persisting or starting core.
func ValidateSettings(s Settings) error {
	if len(s.Upstreams) == 0 {
		return errors.New("至少需要配置一个上游代理策略")
	}
	seenNames := make(map[string]bool)
	for i, u := range s.Upstreams {
		name := strings.TrimSpace(u.Name)
		if name == "" {
			return fmt.Errorf("第 %d 个代理策略名称不能为空", i+1)
		}
		if strings.ContainsAny(name, ",\r\n") {
			return fmt.Errorf("策略名称 %q 不能包含逗号或换行符", name)
		}
		lowerName := strings.ToLower(name)
		if reservedPolicyNames[lowerName] {
			return fmt.Errorf("策略名称 %q 是 Mihomo 保留关键字，请换一个名称", name)
		}
		if seenNames[lowerName] {
			return fmt.Errorf("策略名称 %q 重复，请保证每个策略名称唯一", name)
		}
		seenNames[lowerName] = true

		if u.Type != "socks5" && u.Type != "http" {
			return fmt.Errorf("策略 %q 的协议必须是 socks5 或 http", name)
		}
		if strings.TrimSpace(u.Server) == "" {
			return fmt.Errorf("策略 %q 的服务器地址不能为空", name)
		}
		if u.Port <= 0 || u.Port > 65535 {
			return fmt.Errorf("策略 %q 的端口必须在 1-65535 之间", name)
		}
	}
	return nil
}

// LoadSettings reads settings.json, returning defaults if it does not exist.
func LoadSettings(path string) (Settings, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultSettings(), nil
		}
		return DefaultSettings(), err
	}
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return DefaultSettings(), fmt.Errorf("解析配置文件失败: %w", err)
	}
	return NormalizeSettings(s), nil
}

// SaveSettings writes settings.json atomically.
func SaveSettings(path string, s Settings) error {
	s = NormalizeSettings(s)
	if err := ValidateSettings(s); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// NormalizeFolderPath cleans a Windows path and strips trailing separators.
func NormalizeFolderPath(folder string) string {
	p := strings.TrimSpace(folder)
	if p == "" {
		return ""
	}
	p = strings.Trim(p, `"`)
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	p = filepath.Clean(p)
	p = strings.TrimRight(p, `\/`)
	return p
}

// FolderToProcessPathRegex builds a case-insensitive RE2 regex matching any
// executable inside folder or its subdirectories, while avoiding commas and
// literal parentheses that would break Mihomo's rule / AND((...)) parser.
func FolderToProcessPathRegex(folder string) string {
	clean := NormalizeFolderPath(folder)
	if clean == "" {
		return ""
	}
	rawParts := strings.FieldsFunc(clean, func(r rune) bool {
		return r == '\\' || r == '/'
	})
	if len(rawParts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" {
			continue
		}
		q := regexp.QuoteMeta(seg)
		q = strings.ReplaceAll(q, `\(`, `\x28`)
		q = strings.ReplaceAll(q, `\)`, `\x29`)
		q = strings.ReplaceAll(q, `(`, `\x28`)
		q = strings.ReplaceAll(q, `)`, `\x29`)
		q = strings.ReplaceAll(q, `,`, `\x2c`)
		parts = append(parts, q)
	}
	if len(parts) == 0 {
		return ""
	}
	return `(?i)^` + strings.Join(parts, `[\\/]`) + `[\\/].+$`
}

// IsExeRulePath returns true when path targets a single .exe executable file.
func IsExeRulePath(path string) bool {
	clean := NormalizeFolderPath(path)
	if clean == "" {
		return false
	}
	return strings.EqualFold(filepath.Ext(clean), ".exe")
}

// ExeToProcessPathRegex builds a case-insensitive RE2 regex matching a single
// executable file path exactly, while avoiding commas and literal parentheses
// that would break Mihomo's rule / AND((...)) parser.
func ExeToProcessPathRegex(exePath string) string {
	clean := NormalizeFolderPath(exePath)
	if clean == "" {
		return ""
	}
	rawParts := strings.FieldsFunc(clean, func(r rune) bool {
		return r == '\\' || r == '/'
	})
	if len(rawParts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" {
			continue
		}
		q := regexp.QuoteMeta(seg)
		q = strings.ReplaceAll(q, `\(`, `\x28`)
		q = strings.ReplaceAll(q, `\)`, `\x29`)
		q = strings.ReplaceAll(q, `(`, `\x28`)
		q = strings.ReplaceAll(q, `)`, `\x29`)
		q = strings.ReplaceAll(q, `,`, `\x2c`)
		parts = append(parts, q)
	}
	if len(parts) == 0 {
		return ""
	}
	return `(?i)^` + strings.Join(parts, `[\\/]`) + `$`
}

// RuleToProcessPathRegex builds a PROCESS-PATH-REGEX for either a single .exe
// file (exact match) or a directory (recursive match).
func RuleToProcessPathRegex(path string) string {
	if IsExeRulePath(path) {
		return ExeToProcessPathRegex(path)
	}
	return FolderToProcessPathRegex(path)
}

// yamlSingleQuote wraps s in YAML single quotes, escaping internal single quotes.
func yamlSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// isPrivateOrLocalIPv4 returns true if ip is covered by default RFC1918/local excludes.
func isPrivateOrLocalIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
	}
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err == nil && network.Contains(ip4) {
			return true
		}
	}
	return false
}

// GenerateMihomoYAML produces a minimal, self-contained multi-policy Mihomo configuration.
func GenerateMihomoYAML(s Settings, controllerAddr, dnsAddr, secret string) string {
	s = NormalizeSettings(s)
	dnsAddr = strings.TrimSpace(dnsAddr)
	if dnsAddr == "" {
		dnsAddr = "127.0.0.1:1053"
	}

	var b strings.Builder
	b.WriteString("# Auto-generated by mihomo-app-router. Edit via the local Web UI.\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: info\n")
	b.WriteString("ipv6: false\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("find-process-mode: always\n")
	b.WriteString("tcp-concurrent: true\n")
	fmt.Fprintf(&b, "external-controller: %s\n", yamlSingleQuote(controllerAddr))
	fmt.Fprintf(&b, "secret: %s\n\n", yamlSingleQuote(secret))

	b.WriteString("profile:\n")
	b.WriteString("  store-selected: false\n")
	b.WriteString("  store-fake-ip: false\n\n")

	b.WriteString("tun:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  stack: mixed\n")
	b.WriteString("  device: MihomoAppRouterTun\n")
	b.WriteString("  dns-hijack:\n")
	b.WriteString("    - 'any:53'\n")
	b.WriteString("    - 'tcp://any:53'\n")
	b.WriteString("  auto-route: true\n")
	b.WriteString("  auto-detect-interface: true\n")
	b.WriteString("  strict-route: false\n")
	b.WriteString("  route-exclude-address:\n")
	excludes := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
	}
	seenExcludes := make(map[string]bool)
	for _, ex := range excludes {
		seenExcludes[ex] = true
	}
	for _, u := range s.Upstreams {
		if ip := net.ParseIP(u.Server); ip != nil && ip.To4() != nil && !isPrivateOrLocalIPv4(ip) {
			cidr := ip.To4().String() + "/32"
			if !seenExcludes[cidr] {
				seenExcludes[cidr] = true
				excludes = append(excludes, cidr)
			}
		}
	}
	for _, ex := range excludes {
		fmt.Fprintf(&b, "    - %s\n", ex)
	}
	b.WriteString("\n")

	b.WriteString("sniffer:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  force-dns-mapping: true\n")
	b.WriteString("  parse-pure-ip: true\n")
	b.WriteString("  override-destination: true\n")
	b.WriteString("  sniff:\n")
	b.WriteString("    HTTP:\n")
	b.WriteString("      ports: [80, 8080-8880]\n")
	b.WriteString("      override-destination: true\n")
	b.WriteString("    TLS:\n")
	b.WriteString("      ports: [443, 8443]\n")
	b.WriteString("    QUIC:\n")
	b.WriteString("      ports: [443, 8443]\n")
	b.WriteString("  skip-domain:\n")
	b.WriteString("    - 'Mijia Cloud'\n")
	b.WriteString("    - '+.push.apple.com'\n\n")

	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	fmt.Fprintf(&b, "  listen: %s\n", dnsAddr)
	b.WriteString("  ipv6: false\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  fake-ip-range: 198.18.0.1/16\n")
	effectiveDNS := s.LocalDNS
	if len(effectiveDNS) == 0 {
		effectiveDNS = []string{"system"}
	}
	bootstrapDNS := make([]string, 0, len(s.LocalDNS))
	for _, ns := range s.LocalDNS {
		host := ns
		if h, _, err := net.SplitHostPort(ns); err == nil {
			host = h
		}
		if net.ParseIP(host) != nil {
			bootstrapDNS = append(bootstrapDNS, ns)
		}
	}
	if len(bootstrapDNS) == 0 {
		bootstrapDNS = []string{"223.5.5.5", "119.29.29.29"}
	}

	writeDNSList := func(key string, servers []string) {
		fmt.Fprintf(&b, "  %s:\n", key)
		for _, ns := range servers {
			fmt.Fprintf(&b, "    - %s\n", yamlSingleQuote(ns))
		}
	}
	writeDNSList("default-nameserver", bootstrapDNS)
	writeDNSList("nameserver", effectiveDNS)
	writeDNSList("direct-nameserver", effectiveDNS)
	writeDNSList("proxy-server-nameserver", effectiveDNS)
	b.WriteString("  fake-ip-filter:\n")
	fakeIPFilters := []string{
		"*.lan",
		"*.local",
		"localhost.ptlogin2.qq.com",
		"+.msftconnecttest.com",
		"+.msftncsi.com",
		"time.*.com",
		"time.*.gov",
		"time.*.edu.cn",
		"time.*.apple.com",
		"ntp.*.com",
		"stun.*.*",
		"stun.*.*.*",
		"+.stun.*.*",
		"+.stun.*.*.*",
		"+.stun.*.*.*.*",
		"lens.l.google.com",
	}
	for _, f := range fakeIPFilters {
		fmt.Fprintf(&b, "    - %s\n", yamlSingleQuote(f))
	}
	b.WriteString("\n")

	b.WriteString("proxies:\n")
	for _, u := range s.Upstreams {
		fmt.Fprintf(&b, "  - name: %s\n", yamlSingleQuote(u.Name))
		fmt.Fprintf(&b, "    type: %s\n", u.Type)
		fmt.Fprintf(&b, "    server: %s\n", yamlSingleQuote(u.Server))
		fmt.Fprintf(&b, "    port: %d\n", u.Port)
		if u.Type == "socks5" {
			fmt.Fprintf(&b, "    udp: %t\n", u.UDP)
		}
		if u.Username != "" {
			fmt.Fprintf(&b, "    username: %s\n", yamlSingleQuote(u.Username))
		}
		if u.Password != "" {
			fmt.Fprintf(&b, "    password: %s\n", yamlSingleQuote(u.Password))
		}
	}
	b.WriteString("\n")

	b.WriteString("rules:\n")
	fixedDirect := []string{
		"PROCESS-NAME,mihomo.exe,DIRECT",
		"PROCESS-NAME,mihomo-app-router.exe,DIRECT",
		"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
		"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
		"IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
		"IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
	}
	for _, r := range fixedDirect {
		fmt.Fprintf(&b, "  - %s\n", yamlSingleQuote(r))
	}

	type resolvedFolder struct {
		normPath string
		isFile   bool
		regex    string
		upstream UpstreamConfig
	}
	resolved := make([]resolvedFolder, 0, len(s.Folders))
	for _, f := range s.Folders {
		if !f.Enabled {
			continue
		}
		norm := NormalizeFolderPath(f.Path)
		rx := RuleToProcessPathRegex(norm)
		if rx == "" {
			continue
		}
		up, ok := FindUpstream(s, f.UpstreamID)
		if !ok {
			up = s.Upstreams[0]
		}
		resolved = append(resolved, resolvedFolder{
			normPath: norm,
			isFile:   IsExeRulePath(norm),
			regex:    rx,
			upstream: up,
		})
	}

	// Sort single .exe rules ahead of folder rules, and deeper subfolders ahead of parent folders.
	sort.SliceStable(resolved, func(i, j int) bool {
		if resolved[i].isFile != resolved[j].isFile {
			return resolved[i].isFile
		}
		return len(resolved[i].normPath) > len(resolved[j].normPath)
	})

	for _, rf := range resolved {
		if rf.upstream.BlockQUIC {
			quicRule := fmt.Sprintf("AND,((NETWORK,udp),(DST-PORT,443),(PROCESS-PATH-REGEX,%s)),REJECT", rf.regex)
			fmt.Fprintf(&b, "  - %s\n", yamlSingleQuote(quicRule))
		}
		rule := fmt.Sprintf("PROCESS-PATH-REGEX,%s,%s", rf.regex, rf.upstream.Name)
		fmt.Fprintf(&b, "  - %s\n", yamlSingleQuote(rule))
	}

	b.WriteString("  - 'MATCH,DIRECT'\n")
	return b.String()
}

// InspectFolder checks whether a folder or single .exe rule exists and counts .exe files.
func InspectFolder(folder string) FolderStat {
	stat := FolderStat{Path: folder}
	if IsExeRulePath(folder) {
		stat.IsFile = true
		info, err := os.Stat(folder)
		if err == nil && !info.IsDir() {
			stat.Exists = true
			stat.ExeCount = 1
		}
		return stat
	}
	info, err := os.Stat(folder)
	if err != nil || !info.IsDir() {
		return stat
	}
	stat.Exists = true

	const maxVisited = 5000
	visited := 0
	stopWalk := errors.New("limit reached")
	_ = filepath.WalkDir(folder, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		visited++
		if visited > maxVisited {
			stat.Truncated = true
			return stopWalk
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(d.Name()), ".exe") {
			stat.ExeCount++
		}
		return nil
	})
	return stat
}

// InspectFolders returns stats for every folder rule.
func InspectFolders(folders []FolderRule) []FolderStat {
	out := make([]FolderStat, 0, len(folders))
	for _, f := range folders {
		out = append(out, InspectFolder(f.Path))
	}
	return out
}

// HasEnabledFolder returns true if at least one folder rule is enabled.
func HasEnabledFolder(s Settings) bool {
	for _, f := range s.Folders {
		if f.Enabled && NormalizeFolderPath(f.Path) != "" {
			return true
		}
	}
	return false
}
