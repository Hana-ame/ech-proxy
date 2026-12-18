package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func withMockAutoStart(t *testing.T, supported bool, exe string) map[string]string {
	t.Helper()
	origSupported, origExec, origArg0 := autostartSupported, autostartExecutable, autostartFallbackArg0
	origRead, origWrite, origDelete := autostartReadValue, autostartWriteValue, autostartDeleteValue

	reg := map[string]string{}
	autostartSupported = supported
	autostartExecutable = func() (string, error) {
		if exe == "" {
			return "", errors.New("missing exe")
		}
		return exe, nil
	}
	autostartFallbackArg0 = func() string { return exe }
	autostartReadValue = func() (string, error) { return reg[autoStartValueName], nil }
	autostartWriteValue = func(v string) error { reg[autoStartValueName] = v; return nil }
	autostartDeleteValue = func() error { delete(reg, autoStartValueName); return nil }

	t.Cleanup(func() {
		autostartSupported = origSupported
		autostartExecutable = origExec
		autostartFallbackArg0 = origArg0
		autostartReadValue = origRead
		autostartWriteValue = origWrite
		autostartDeleteValue = origDelete
	})
	return reg
}

func TestBuildAutoStartCommand(t *testing.T) {
	cmd, err := buildAutoStartCommand(filepath.Join("Program Files", "ECH Proxy", "ech-proxy.exe"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(cmd, `"`) || !strings.HasSuffix(cmd, `" -no-browser`) || !strings.Contains(cmd, "ECH Proxy") {
		t.Fatalf("invalid autostart command: %q", cmd)
	}
	if _, err := buildAutoStartCommand("   "); err == nil {
		t.Fatalf("expected error on empty path")
	}
}

func TestAutoStartRegistryLifecycle(t *testing.T) {
	reg := withMockAutoStart(t, true, filepath.Join("C:", "Program Files", "ech proxy", "ech-proxy.exe"))

	if AutoStartEnabled() {
		t.Fatal("initial state should be disabled")
	}
	if err := SetAutoStart(true); err != nil {
		t.Fatalf("enable failed: %v", err)
	}
	val := reg[autoStartValueName]
	cmd, err := AutoStartCommand()
	if err != nil || val == "" || val != cmd || !strings.HasPrefix(val, `"`) || !strings.HasSuffix(val, `" -no-browser`) {
		t.Fatalf("bad written value %q (cmd=%q, err=%v)", val, cmd, err)
	}
	if !AutoStartEnabled() {
		t.Fatal("expected enabled after write")
	}
	if err := SetAutoStart(false); err != nil {
		t.Fatalf("disable failed: %v", err)
	}
	if _, ok := reg[autoStartValueName]; ok || AutoStartEnabled() {
		t.Fatal("expected registry value deleted and disabled")
	}
}

func TestAutoStartUnsupportedOS(t *testing.T) {
	withMockAutoStart(t, false, "ech-proxy")

	if AutoStartSupported() || AutoStartEnabled() {
		t.Fatal("unsupported OS must report supported=false and enabled=false")
	}
	if err := SetAutoStart(true); !errors.Is(err, errAutoStartUnsupported) {
		t.Fatalf("got %v, want errAutoStartUnsupported", err)
	}
	if err := SetAutoStart(false); !errors.Is(err, errAutoStartUnsupported) {
		t.Fatalf("got %v, want errAutoStartUnsupported", err)
	}
}

func TestAutoStartCLIAndTray(t *testing.T) {
	withMockAutoStart(t, true, filepath.Join("C:", "My Apps", "ech-proxy.exe"))
	noEnv := func(string) string { return "" }

	for _, tc := range []struct {
		flag, action, wantOut string
		wantEnabled           bool
	}{
		{"-autostart", "autostart", "已启用开机自启动", true},
		{"-autostart-status", "autostart-status", "已启用", true},
		{"-no-autostart", "autostart-off", "已禁用开机自启动", false},
	} {
		cmd, err := parseCLIArgs("ech-proxy.exe", []string{tc.flag}, noEnv)
		if err != nil || cmd.Action != tc.action {
			t.Fatalf("%s => (%q, %v), want %q", tc.flag, cmd.Action, err, tc.action)
		}
		var out bytes.Buffer
		if code := runToolAction(cmd, &out); code != 0 || !strings.Contains(out.String(), tc.wantOut) {
			t.Fatalf("%s exit=%d out=%q", tc.flag, code, out.String())
		}
		if AutoStartEnabled() != tc.wantEnabled {
			t.Fatalf("%s enabled=%v, want %v", tc.flag, AutoStartEnabled(), tc.wantEnabled)
		}
	}

	tc := NewTrayController("127.0.0.1:8443", "", "", nil, nil, nil)
	refreshed := 0
	tc.OnStateChanged = func() { refreshed++ }
	tc.HandleCommand(TrayCmdAutoStart)
	if !tc.AutoStartEnabled() || refreshed != 1 {
		t.Fatalf("tray toggle failed: enabled=%v refreshed=%d", tc.AutoStartEnabled(), refreshed)
	}
}
