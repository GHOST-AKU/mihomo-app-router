package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unsafe"
)

func TestExeToProcessPathRegex(t *testing.T) {
	cases := []struct {
		name        string
		exePath     string
		shouldMatch []string
		shouldMiss  []string
	}{
		{
			name:    "simple exe",
			exePath: `D:\Apps\SampleApp\Sample.exe`,
			shouldMatch: []string{
				`D:\Apps\SampleApp\Sample.exe`,
				`d:\apps\sampleapp\sample.exe`,
				`D:/Apps/SampleApp/Sample.EXE`,
			},
			shouldMiss: []string{
				`D:\Apps\SampleApp\Sample.exe.bak`,
				`D:\Apps\SampleApp\Sample2.exe`,
				`D:\Apps\SampleApp\SampleXexe`,
				`D:\Apps\SampleApp\sub\Sample.exe`,
				`D:\Apps\SampleApp`,
			},
		},
		{
			name:    "spaces parens comma",
			exePath: `C:\Program Files (x86)\My, App.v1\tool.exe`,
			shouldMatch: []string{
				`C:\Program Files (x86)\My, App.v1\tool.exe`,
				`c:/program files (x86)/my, app.v1/tool.exe`,
			},
			shouldMiss: []string{
				`C:\Program Files (x86)\My, App.v1\helper.exe`,
				`C:\Program Files (x86)\My, App.v1\toolXexe`,
				`C:\Program Files (x86)\Other\tool.exe`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rxStr := ExeToProcessPathRegex(tc.exePath)
			if !strings.HasSuffix(rxStr, "$") {
				t.Fatalf("expected exact-match regex ending in $, got %s", rxStr)
			}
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

func TestSingleExeRuleYAMLAndPriority(t *testing.T) {
	s := Settings{
		Upstreams: []UpstreamConfig{
			{ID: "p1", Name: "Proxy-A", Type: "socks5", Server: "127.0.0.1", Port: 1080, UDP: true, BlockQUIC: false},
			{ID: "p2", Name: "Proxy-B", Type: "socks5", Server: "127.0.0.1", Port: 1081, UDP: true, BlockQUIC: true},
		},
		Folders: []FolderRule{
			{Path: `D:\Apps\Suite`, Enabled: true, UpstreamID: "p1"},
			{Path: `D:\Apps\Suite\Client.exe`, Enabled: true, UpstreamID: "p2"},
		},
		UIPort: 17891,
	}

	yml := GenerateMihomoYAML(s, "127.0.0.1:19090", "127.0.0.1:1053", "secret")
	exeRx := ExeToProcessPathRegex(`D:\Apps\Suite\Client.exe`)
	folderRx := FolderToProcessPathRegex(`D:\Apps\Suite`)

	wantExeQUIC := "AND,((NETWORK,udp),(DST-PORT,443),(PROCESS-PATH-REGEX," + exeRx + ")),REJECT"
	wantExeRule := "PROCESS-PATH-REGEX," + exeRx + ",Proxy-B"
	wantFolderRule := "PROCESS-PATH-REGEX," + folderRx + ",Proxy-A"

	idxExeQUIC := strings.Index(yml, wantExeQUIC)
	idxExeRule := strings.Index(yml, wantExeRule)
	idxFolderRule := strings.Index(yml, wantFolderRule)

	if idxExeQUIC < 0 {
		t.Fatalf("missing single exe QUIC rule %q in:\n%s", wantExeQUIC, yml)
	}
	if idxExeRule < 0 {
		t.Fatalf("missing single exe rule %q in:\n%s", wantExeRule, yml)
	}
	if idxFolderRule < 0 {
		t.Fatalf("missing folder rule %q in:\n%s", wantFolderRule, yml)
	}
	if !(idxExeQUIC < idxExeRule && idxExeRule < idxFolderRule) {
		t.Fatalf("expected single exe rules ahead of parent folder rule (quic=%d exe=%d folder=%d):\n%s",
			idxExeQUIC, idxExeRule, idxFolderRule, yml)
	}
}

func TestInspectSingleExeFile(t *testing.T) {
	tmp := t.TempDir()
	existing := filepath.Join(tmp, "sample.exe")
	if err := os.WriteFile(existing, []byte("stub"), 0600); err != nil {
		t.Fatal(err)
	}
	st := InspectFolder(existing)
	if !st.IsFile || !st.Exists || st.ExeCount != 1 {
		t.Fatalf("unexpected existing exe stat: %+v", st)
	}

	missing := filepath.Join(tmp, "missing.exe")
	stMissing := InspectFolder(missing)
	if !stMissing.IsFile || stMissing.Exists || stMissing.ExeCount != 0 {
		t.Fatalf("unexpected missing exe stat: %+v", stMissing)
	}
}

func TestPickFileEndpointMethodAndCSRF(t *testing.T) {
	tmp := t.TempDir()
	core := NewCoreManager(tmp, nil)
	ws := NewWebServer(tmp, filepath.Join(tmp, "settings.json"), DefaultSettings(), core)
	h := ws.Handler()

	// GET should be rejected with 405
	getReq := httptest.NewRequest(http.MethodGet, "/api/pick-file", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/pick-file code = %d, want 405", rec.Code)
	}

	// Cross-origin POST should be rejected with 403
	badReq := httptest.NewRequest(http.MethodPost, "/api/pick-file", bytes.NewBufferString(`{}`))
	badReq.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST /api/pick-file code = %d, want 403", rec.Code)
	}
}

func TestComDlgFilterSpecSize(t *testing.T) {
	want := 2 * unsafe.Sizeof(uintptr(0))
	got := unsafe.Sizeof(comDlgFilterSpec{})
	if got != want {
		t.Fatalf("comDlgFilterSpec size = %d, want %d", got, want)
	}
}
