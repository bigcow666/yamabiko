// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// font is an OpenType file of one table, a cmap with a format 4 subtable
// (0xE100-0xE102, and the 0xFFFF that ends it) and a format 12 one
// (0xF0000-0xF0001).
func font() []byte {
	u16 := func(v ...uint16) (b []byte) {
		for _, x := range v {
			b = be.AppendUint16(b, x)
		}
		return
	}
	u32 := func(v ...uint32) (b []byte) {
		for _, x := range v {
			b = be.AppendUint32(b, x)
		}
		return
	}
	four := append(u16(4, 32, 0, 4, 0, 0, 0), u16(0xE102, 0xFFFF, 0, 0xE100, 0xFFFF, 1, 1, 0, 0)...)
	twelve := append(append(u16(12, 0), u32(28, 0, 1)...), u32(0xF0000, 0xF0001, 9)...)
	cmap := append(u16(0, 2), append(append(u16(3, 1), u32(20)...), append(u16(3, 10), u32(20+uint32(len(four)))...)...)...)
	cmap = append(append(cmap, four...), twelve...)
	head := append(append([]byte("OTTO"), u16(1, 0, 0, 0)...), append([]byte("cmap"), u32(0, 28, uint32(len(cmap)))...)...)
	return append(head, cmap...)
}

func TestTheCharacterMapIsReadInBothItsForms(t *testing.T) {
	got, err := cmapCodepoints(font())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []uint32{0xE100, 0xE101, 0xE102, 0xF0000, 0xF0001} {
		if !got[c] {
			t.Errorf("%#x is not in the map read", c)
		}
	}
	if len(got) != 5 {
		t.Errorf("%d code points read, the font maps 5", len(got))
	}
	if _, err := cmapCodepoints(font()[:60]); err == nil {
		t.Error("a font cut short was read without complaint")
	}
}

func TestAnIconTheFontLacksIsNamedWithItsFile(t *testing.T) {
	dir := t.TempDir()
	put := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, path)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, path), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("sdk/packages/flutter/lib/src/material/icons.dart",
		"static const IconData here = IconData(0xe100, fontFamily: 'MaterialIcons');\n"+
			"static const IconData gone =\n      IconData(0xe2ff, fontFamily: 'MaterialIcons');\n")
	put("panel/data/flutter_assets/fonts/MaterialIcons-Regular.otf", string(font()))
	put("lib/a.dart", "final x = Icons.here;")
	said, err := check(filepath.Join(dir, "panel"), filepath.Join(dir, "sdk"), filepath.Join(dir, "lib"))
	if err != nil || !strings.Contains(said, "all 1 icons") {
		t.Fatalf("a font with every icon: %q, %v", said, err)
	}
	put("lib/b.dart", "final y = Icons.gone;")
	if _, err := check(filepath.Join(dir, "panel"), filepath.Join(dir, "sdk"), filepath.Join(dir, "lib")); err == nil || !strings.Contains(err.Error(), "gone in b.dart") {
		t.Errorf("an icon the font lacks: %v", err)
	}
}
