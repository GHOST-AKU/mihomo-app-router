//go:build windows

package main

import (
	"syscall"
	"testing"
	"unsafe"
)

func bgraParts(px uint32) (a, r, g, b uint8) {
	return byte(px >> 24), byte(px >> 16), byte(px >> 8), byte(px)
}

func avgLuminance(pixels []uint32) float64 {
	var sum, count float64
	for _, px := range pixels {
		a, r, g, b := bgraParts(px)
		if a == 0 {
			continue
		}
		// Approximate un-premultiplied luminance
		af := float64(a) / 255.0
		sum += (0.2126*float64(r) + 0.7152*float64(g) + 0.0722*float64(b)) / af
		count++
	}
	if count == 0 {
		return 0
	}
	return sum / count
}

func TestBuildTrayRGBAStates(t *testing.T) {
	const size = 32
	lightStopped, err := buildTrayRGBA(trayLightPNG, size, true, false)
	if err != nil {
		t.Fatalf("light stopped: %v", err)
	}
	lightRunning, err := buildTrayRGBA(trayLightPNG, size, true, true)
	if err != nil {
		t.Fatalf("light running: %v", err)
	}
	darkStopped, err := buildTrayRGBA(trayDarkPNG, size, false, false)
	if err != nil {
		t.Fatalf("dark stopped: %v", err)
	}
	darkRunning, err := buildTrayRGBA(trayDarkPNG, size, false, true)
	if err != nil {
		t.Fatalf("dark running: %v", err)
	}

	for name, px := range map[string][]uint32{
		"lightStopped": lightStopped,
		"lightRunning": lightRunning,
		"darkStopped":  darkStopped,
		"darkRunning":  darkRunning,
	} {
		if len(px) != size*size {
			t.Fatalf("%s len = %d, want %d", name, len(px), size*size)
		}
		ca, _, _, _ := bgraParts(px[0])
		if ca != 0 {
			t.Errorf("%s top-left corner alpha = %d, want 0 (transparent)", name, ca)
		}
	}

	lightLum := avgLuminance(lightStopped)
	darkLum := avgLuminance(darkStopped)
	if lightLum <= darkLum {
		t.Errorf("expected light icon luminance (%.1f) > dark icon luminance (%.1f)", lightLum, darkLum)
	}

	// Bottom-right status dot center is at (0.76 * size, 0.76 * size) = (24.32, 24.32).
	dotPos := size * 76 / 100
	dotIdx := dotPos*size + dotPos
	for _, tc := range []struct {
		name    string
		stopped uint32
		running uint32
	}{
		{"light", lightStopped[dotIdx], lightRunning[dotIdx]},
		{"dark", darkStopped[dotIdx], darkRunning[dotIdx]},
	} {
		if tc.running == tc.stopped {
			t.Errorf("%s running dot pixel matches stopped pixel (0x%08x)", tc.name, tc.running)
		}
		a, r, g, b := bgraParts(tc.running)
		if a == 0 || g <= r || g <= b {
			t.Errorf("%s dot pixel should be dominant green, got ARGB=(%d,%d,%d,%d)", tc.name, a, r, g, b)
		}
	}
}

func TestMakeTrayIconsAndSelect(t *testing.T) {
	size := trayIconSize()
	if size < 32 || size > 64 {
		t.Fatalf("trayIconSize = %d, want [32,64]", size)
	}

	ls, err := makeTrayIcon(trayLightPNG, size, true, false)
	if err != nil || ls == 0 {
		t.Fatalf("makeTrayIcon light stopped failed: h=%v err=%v", ls, err)
	}
	lr, err := makeTrayIcon(trayLightPNG, size, true, true)
	if err != nil || lr == 0 {
		procDestroyIcon.Call(ls)
		t.Fatalf("makeTrayIcon light running failed: h=%v err=%v", lr, err)
	}
	ds, err := makeTrayIcon(trayDarkPNG, size, false, false)
	if err != nil || ds == 0 {
		procDestroyIcon.Call(ls)
		procDestroyIcon.Call(lr)
		t.Fatalf("makeTrayIcon dark stopped failed: h=%v err=%v", ds, err)
	}
	dr, err := makeTrayIcon(trayDarkPNG, size, false, true)
	if err != nil || dr == 0 {
		procDestroyIcon.Call(ls)
		procDestroyIcon.Call(lr)
		procDestroyIcon.Call(ds)
		t.Fatalf("makeTrayIcon dark running failed: h=%v err=%v", dr, err)
	}

	app := &TrayApp{
		iconLightStopped: ls,
		iconLightRunning: lr,
		iconDarkStopped:  ds,
		iconDarkRunning:  dr,
	}
	defer app.destroyIcons()

	if got := app.selectIcon(true, false); got != ls {
		t.Errorf("selectIcon(true,false) = %v, want %v", got, ls)
	}
	if got := app.selectIcon(true, true); got != lr {
		t.Errorf("selectIcon(true,true) = %v, want %v", got, lr)
	}
	if got := app.selectIcon(false, false); got != ds {
		t.Errorf("selectIcon(false,false) = %v, want %v", got, ds)
	}
	if got := app.selectIcon(false, true); got != dr {
		t.Errorf("selectIcon(false,true) = %v, want %v", got, dr)
	}
}

func TestThemeHelpers(t *testing.T) {
	// Ensure registry read never panics.
	_ = isSystemLightTheme()

	if !isThemeSettingChange(0) {
		t.Error("expected lParam=0 to trigger theme check")
	}
	colorSet, _ := syscall.UTF16PtrFromString("ImmersiveColorSet")
	if !isThemeSettingChange(uintptr(unsafe.Pointer(colorSet))) {
		t.Error("expected ImmersiveColorSet to trigger theme check")
	}
	other, _ := syscall.UTF16PtrFromString("Environment")
	if isThemeSettingChange(uintptr(unsafe.Pointer(other))) {
		t.Error("expected Environment NOT to trigger theme check")
	}
}
