package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unsafe"
)

func TestFolderToProcessPathRegex(t *testing.T) {
	cases := []struct {
		name        string
		folder      string
		shouldMatch []string
		shouldMiss  []string
	}{
		{
			name:   "simple folder",
			folder: `D:\Apps\SampleApp\`,
			shouldMatch: []string{
				`D:\Apps\SampleApp\SampleApp.exe`,
				`d:\apps\sampleapp\resources\bin\helper.exe`,
				`D:/Apps/SampleApp/sub/worker.exe`,
			},
			shouldMiss: []string{
				`D:\Apps\SampleApp2\foo.exe`,
				`D:\Apps\SampleApp`,
				`C:\Apps\SampleApp\foo.exe`,
			},
		},
		{
			name:   "spaces parens comma",
			folder: `C:\Program Files (x86)\My, App.v1\`,
			shouldMatch: []string{
				`C:\Program Files (x86)\My, App.v1\app.exe`,
				`c:/program files (x86)/my, app.v1/bin/tool.exe`,
			},
			shouldMiss: []string{
				`C:\Program Files (x86)\My, AppX1\app.exe`,
				`C:\Program Files (x86)\Other\app.exe`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rxStr := FolderToProcessPathRegex(tc.folder)
			if strings.Contains(strings.TrimPrefix(rxStr, "(?i)"), "(") || strings.Contains(strings.TrimPrefix(rxStr, "(?i)"), ")") {
				t.Fatalf("regex contains raw parens that break AND rule parser: %s", rxStr)
			}
			if strings.Contains(rxStr, ",") {
				t.Fatalf("regex contains raw comma that breaks Mihomo rule parser: %s", rxStr)
			}
			re, err := regexp.Compile(rxStr)
			if err != nil {
				t.Fatalf("invalid regex %q: %v", rxStr, err)
			}
			for _, m := range tc.shouldMatch {
				if !re.MatchString(m) {
					t.Errorf("expected %q to match %q", m, rxStr)
				}
			}
			for _, m := range tc.shouldMiss {
				if re.MatchString(m) {
					t.Errorf("expected %q NOT to match %q", m, rxStr)
				}
			}
		})
	}
}

func TestLegacySettingsMigration(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "settings.json")
	legacyJSON := `{
  "upstream": {
    "type": "socks5",
    "server": "127.0.0.1",
    "port": 1080,
    "username": "",
    "password": "",
    "udp": true
  },
  "block_quic": true,
  "local_dns": ["223.5.5.5", "119.29.29.29"],
  "auto_start_core": false,
  "ui_port": 17891,
  "folders": [
    {"path": "C:\\Users\\Demo\\AppData\\Local\\Programs\\SampleApp", "enabled": true},
    {"path": "C:\\Users\\Demo\\.sampletool", "enabled": true}
  ]
}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSettings(path)
	if err != nil {
		t.Fatalf("LoadSettings failed: %v", err)
	}
	if len(s.Upstreams) != 1 {
		t.Fatalf("expected 1 migrated upstream, got %d", len(s.Upstreams))
	}
	u := s.Upstreams[0]
	if u.ID != "default" || u.Name != "默认代理" || u.Server != "127.0.0.1" || u.Port != 1080 || !u.BlockQUIC || !u.UDP {
		t.Fatalf("unexpected migrated upstream: %+v", u)
	}
	if len(s.Folders) != 2 {
		t.Fatalf("expected 2 folders, got %d", len(s.Folders))
	}
	for _, f := range s.Folders {
		if f.UpstreamID != "default" {
			t.Errorf("expected folder %q to bind to 'default', got %q", f.Path, f.UpstreamID)
		}
	}
}

func TestMultiPolicyYAMLAndNestedFolderOrder(t *testing.T) {
	s := Settings{
		Upstreams: []UpstreamConfig{
			{
				ID:        "default",
				Name:      "默认代理",
				Type:      "socks5",
				Server:    "127.0.0.1",
				Port:      1080,
				Username:  "user'name",
				Password:  "p@ss",
				UDP:       true,
				BlockQUIC: true,
			},
			{
				ID:        "proxy-b",
				Name:      "Proxy-B",
				Type:      "socks5",
				Server:    "203.0.113.10",
				Port:      1081,
				UDP:       true,
				BlockQUIC: false,
			},
		},
		LocalDNS: []string{"223.5.5.5", "119.29.29.29"},
		UIPort:   17891,
		Folders: []FolderRule{
			{Path: `C:\Program Files (x86)\Test, App`, Enabled: true, UpstreamID: "default"},
			{Path: `C:\Program Files (x86)\Test, App\SubModule`, Enabled: true, UpstreamID: "proxy-b"},
			{Path: `D:\Disabled\App`, Enabled: false, UpstreamID: "proxy-b"},
		},
	}

	yml := GenerateMihomoYAML(s, "127.0.0.1:19090", "127.0.0.1:10530", "deadbeef")

	mustContain := []string{
		"- name: '默认代理'",
		"- name: 'Proxy-B'",
		"listen: 127.0.0.1:10530",
		"port: 1080",
		"port: 1081",
		"username: 'user''name'",
		"password: 'p@ss'",
		"203.0.113.10/32",
		"PROCESS-NAME,mihomo.exe,DIRECT",
		"PROCESS-NAME,mihomo-app-router.exe,DIRECT",
		"PROCESS-PATH-REGEX,(?i)^C:[\\\\/]Program Files \\x28x86\\x29[\\\\/]Test\\x2c App[\\\\/]SubModule[\\\\/].+$,Proxy-B",
		"AND,((NETWORK,udp),(DST-PORT,443),(PROCESS-PATH-REGEX,(?i)^C:[\\\\/]Program Files \\x28x86\\x29[\\\\/]Test\\x2c App[\\\\/].+$)),REJECT",
		"PROCESS-PATH-REGEX,(?i)^C:[\\\\/]Program Files \\x28x86\\x29[\\\\/]Test\\x2c App[\\\\/].+$,默认代理",
		"'MATCH,DIRECT'",
	}
	for _, want := range mustContain {
		if !strings.Contains(yml, want) {
			t.Errorf("generated YAML missing %q\n---YAML---\n%s", want, yml)
		}
	}
	if strings.Contains(yml, "Disabled") {
		t.Errorf("disabled folder should not appear in generated YAML")
	}

	// Deeper subfolder rule MUST appear BEFORE parent folder's QUIC reject and proxy rule.
	subIdx := strings.Index(yml, "SubModule[\\\\/].+$,Proxy-B")
	parentQuicIdx := strings.Index(yml, "AND,((NETWORK,udp),(DST-PORT,443),(PROCESS-PATH-REGEX,(?i)^C:[\\\\/]Program Files \\x28x86\\x29[\\\\/]Test\\x2c App[\\\\/].+$)),REJECT")
	parentProxyIdx := strings.Index(yml, "Test\\x2c App[\\\\/].+$,默认代理")
	if !(subIdx > 0 && parentQuicIdx > subIdx && parentProxyIdx > parentQuicIdx) {
		t.Fatalf("rule ordering wrong: subIdx=%d parentQuicIdx=%d parentProxyIdx=%d\n%s", subIdx, parentQuicIdx, parentProxyIdx, yml)
	}
}

func TestValidateSettingsRejectsBadUpstreamNames(t *testing.T) {
	badCases := []struct {
		name      string
		upstreams []UpstreamConfig
	}{
		{
			name: "reserved DIRECT",
			upstreams: []UpstreamConfig{
				{ID: "a", Name: "DIRECT", Type: "socks5", Server: "127.0.0.1", Port: 1080},
			},
		},
		{
			name: "reserved reject lowercase",
			upstreams: []UpstreamConfig{
				{ID: "a", Name: "reject", Type: "socks5", Server: "127.0.0.1", Port: 1080},
			},
		},
		{
			name: "comma in name",
			upstreams: []UpstreamConfig{
				{ID: "a", Name: "my,proxy", Type: "socks5", Server: "127.0.0.1", Port: 1080},
			},
		},
		{
			name: "duplicate names case-insensitive",
			upstreams: []UpstreamConfig{
				{ID: "a", Name: "ProxyB", Type: "socks5", Server: "127.0.0.1", Port: 1080},
				{ID: "b", Name: "proxyb", Type: "socks5", Server: "127.0.0.1", Port: 1081},
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			s := DefaultSettings()
			s.Upstreams = tc.upstreams
			if err := ValidateSettings(s); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestLauncherConfigParseAndDefault(t *testing.T) {
	tmp := t.TempDir()
	iniPath := filepath.Join(tmp, "launcher.ini")

	// Missing file should auto-create with defaults.
	cfg, err := EnsureAndLoadLauncherConfig(iniPath)
	if err != nil {
		t.Fatalf("EnsureAndLoadLauncherConfig create failed: %v", err)
	}
	if cfg.UIPort != 17891 || cfg.ControllerPort != 19090 || cfg.DNSPort != 1053 || cfg.HasUIPort {
		t.Fatalf("unexpected default launcher config: %+v", cfg)
	}
	if _, err := os.Stat(iniPath); err != nil {
		t.Fatalf("expected launcher.ini to be created: %v", err)
	}

	// Parse custom values with BOM, comments, inline comments, and auto-port 0.
	custom := "\uFEFF# comment\n; semicolon\nui_port = 0 # auto port\ncontroller_port=19191\ndns_port = 10530 ; custom dns\ninvalid_port=99999\n"
	if err := os.WriteFile(iniPath, []byte(custom), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err = EnsureAndLoadLauncherConfig(iniPath)
	if err != nil {
		t.Fatalf("EnsureAndLoadLauncherConfig parse failed: %v", err)
	}
	if !cfg.HasUIPort || cfg.UIPort != 0 {
		t.Fatalf("expected ui_port=0 with HasUIPort=true, got %+v", cfg)
	}
	if cfg.ControllerPort != 19191 || cfg.DNSPort != 10530 {
		t.Fatalf("unexpected parsed ports: %+v", cfg)
	}
}

func TestEmptyLocalDNSUsesSystem(t *testing.T) {
	s := DefaultSettings()
	s.LocalDNS = []string{" ", ""}
	s = NormalizeSettings(s)
	if len(s.LocalDNS) != 0 {
		t.Fatalf("expected blank LocalDNS to normalize to empty slice, got %+v", s.LocalDNS)
	}
	if err := ValidateSettings(s); err != nil {
		t.Fatalf("expected empty LocalDNS to be valid, got %v", err)
	}
	yml := GenerateMihomoYAML(s, "127.0.0.1:19090", "127.0.0.1:1053", "secret")
	for _, want := range []string{
		"default-nameserver:\n    - '223.5.5.5'",
		"nameserver:\n    - 'system'",
		"direct-nameserver:\n    - 'system'",
		"proxy-server-nameserver:\n    - 'system'",
	} {
		if !strings.Contains(yml, want) {
			t.Fatalf("expected YAML to contain %q\n---YAML---\n%s", want, yml)
		}
	}
}

func TestCoreManagerResolvesCoreSubdirAndLegacyFallback(t *testing.T) {
	// Case 1: organized core\ subdir
	base := t.TempDir()
	coreSub := filepath.Join(base, "core")
	if err := os.MkdirAll(coreSub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coreSub, "mihomo.exe"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(coreSub, "wintun.dll"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	cm := NewCoreManager(base, nil)
	if cm.CoreDir() != coreSub {
		t.Fatalf("CoreDir() = %q, want %q", cm.CoreDir(), coreSub)
	}
	if !cm.MihomoFound() || !cm.WintunFound() {
		t.Fatalf("expected MihomoFound and WintunFound to be true in core\\ layout")
	}
	if cm.ConfigPath() != filepath.Join(base, "config", "mihomo.yaml") {
		t.Fatalf("unexpected ConfigPath(): %q", cm.ConfigPath())
	}

	// Case 2: legacy flat layout fallback
	legacyBase := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacyBase, "mihomo.exe"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyBase, "wintun.dll"), []byte("x"), 0755); err != nil {
		t.Fatal(err)
	}
	cmLegacy := NewCoreManager(legacyBase, nil)
	if cmLegacy.CoreDir() != legacyBase {
		t.Fatalf("legacy CoreDir() = %q, want %q", cmLegacy.CoreDir(), legacyBase)
	}
	if !cmLegacy.MihomoFound() || !cmLegacy.WintunFound() {
		t.Fatalf("expected legacy MihomoFound and WintunFound to be true")
	}
}

func TestUpstreamOrderPreservedInYAML(t *testing.T) {
	s := Settings{
		Upstreams: []UpstreamConfig{
			{ID: "second", Name: "Proxy-B", Type: "socks5", Server: "127.0.0.1", Port: 1081, UDP: true, BlockQUIC: false},
			{ID: "first", Name: "默认代理", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: true, BlockQUIC: true},
		},
		Folders: []FolderRule{
			{Path: `D:\MissingPolicy\App`, Enabled: true, UpstreamID: "does-not-exist"},
		},
	}
	norm := NormalizeSettings(s)
	if norm.Folders[0].UpstreamID != "second" {
		t.Fatalf("expected unknown UpstreamID to fall back to first policy 'second', got %q", norm.Folders[0].UpstreamID)
	}
	yml := GenerateMihomoYAML(norm, "127.0.0.1:19090", "127.0.0.1:1053", "abc")
	idxSecond := strings.Index(yml, "- name: 'Proxy-B'")
	idxDefault := strings.Index(yml, "- name: '默认代理'")
	if !(idxSecond > 0 && idxDefault > idxSecond) {
		t.Fatalf("expected proxies order to follow s.Upstreams (Proxy-B before 默认代理):\n%s", yml)
	}
}

func TestJobObjectStructSize(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		got := unsafe.Sizeof(jobObjectExtendedLimitInformation{})
		if got != 144 {
			t.Fatalf("jobObjectExtendedLimitInformation size = %d, want 144 on amd64", got)
		}
	}
}

func TestWebServerAPIAndCSRF(t *testing.T) {
	tmp := t.TempDir()
	settingsPath := filepath.Join(tmp, "settings.json")
	core := NewCoreManager(tmp, nil)
	ws := NewWebServer(tmp, settingsPath, DefaultSettings(), core)
	h := ws.Handler()

	// GET /
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	html := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(html, "上游代理策略") || !strings.Contains(html, "moveFolder") {
		t.Fatalf("GET / unexpected response: code=%d", rec.Code)
	}

	// GET /api/state
	req = httptest.NewRequest(http.MethodGet, "/api/state", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/state code=%d", rec.Code)
	}
	var st struct {
		OK       bool     `json:"ok"`
		Settings Settings `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.OK {
		t.Fatalf("GET /api/state invalid JSON: %s", rec.Body.String())
	}
	if len(st.Settings.Upstreams) != 1 || st.Settings.Upstreams[0].Server != "127.0.0.1" || st.Settings.Upstreams[0].Port != 1080 {
		t.Fatalf("unexpected default upstreams: %+v", st.Settings.Upstreams)
	}

	// CSRF rejection on POST /api/settings
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewBufferString(`{}`))
	badOriginReq.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badOriginReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Origin, got %d", rec.Code)
	}

	// Valid POST /api/settings with two upstreams and empty local_dns (system DNS)
	body, _ := json.Marshal(map[string]any{
		"settings": Settings{
			Upstreams: []UpstreamConfig{
				{ID: "default", Name: "默认代理", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: true, BlockQUIC: true},
				{ID: "proxy-b", Name: "Proxy-B", Type: "socks5", Server: "127.0.0.1", Port: 1081, UDP: true, BlockQUIC: false},
			},
			LocalDNS: []string{},
			UIPort:   17891,
			Folders:  []FolderRule{{Path: tmp, Enabled: true, UpstreamID: "proxy-b"}},
		},
		"apply": false,
	})
	saveReq := httptest.NewRequest(http.MethodPost, "/api/settings", bytes.NewReader(body))
	saveReq.Header.Set("Origin", "http://127.0.0.1:17891")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, saveReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/settings failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(ws.GetSettings().LocalDNS) != 0 {
		t.Fatalf("expected empty LocalDNS to persist, got %+v", ws.GetSettings().LocalDNS)
	}
}
