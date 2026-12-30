package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// LauncherConfig holds startup local listening ports loaded from launcher.ini.
// A port value of 0 means "automatically choose a free local port".
type LauncherConfig struct {
	UIPort         int
	ControllerPort int
	DNSPort        int
	HasUIPort      bool
}

// DefaultLauncherConfig returns default local ports.
func DefaultLauncherConfig() LauncherConfig {
	return LauncherConfig{
		UIPort:         17891,
		ControllerPort: 19090,
		DNSPort:        1053,
	}
}

// DefaultLauncherINIContent returns the default annotated launcher.ini template.
func DefaultLauncherINIContent() string {
	return `# Mihomo App Router 启动端口配置（修改后重启程序生效）
# 如果以下端口被本机其他软件占用，修改此处即可；设为 0 表示启动时自动分配空闲端口

# 本地 Web 配置面板端口（默认 17891）
ui_port=17891

# Mihomo 内核控制 API 端口（默认 19090）
controller_port=19090

# Mihomo 本地 DNS 监听端口（默认 1053）
dns_port=1053
`
}

// EnsureAndLoadLauncherConfig creates launcher.ini with defaults if missing,
// then parses key=value overrides.
func EnsureAndLoadLauncherConfig(path string) (LauncherConfig, error) {
	cfg := DefaultLauncherConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.WriteFile(path, []byte(DefaultLauncherINIContent()), 0644)
			return cfg, nil
		}
		return cfg, err
	}

	content := strings.TrimPrefix(string(data), "\uFEFF")
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Strip inline comments.
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		port, convErr := strconv.Atoi(val)
		if convErr != nil || port < 0 || port > 65535 {
			continue
		}
		switch key {
		case "ui_port":
			cfg.UIPort = port
			cfg.HasUIPort = true
		case "controller_port":
			cfg.ControllerPort = port
		case "dns_port":
			cfg.DNSPort = port
		}
	}
	return cfg, nil
}
