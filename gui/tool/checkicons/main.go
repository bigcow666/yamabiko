// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command checkicons checks that a built panel's icon font has every icon
// the panel's code names.
//
//	go run ./gui/tool/checkicons PANEL_DIR [FLUTTER_ROOT]
//
// Run it from the repository's root. A release build keeps of the icon font
// only the icons the code uses. Flutter has been seen to leave an older
// build's font in place: the panel then came up with blanks where the newer
// icons should be. This reads the icons named in gui/lib (Icons.name), their
// code points from the Flutter SDK's icons.dart, and the font's character
// map, and fails if one is missing.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	be       = binary.BigEndian
	iconData = regexp.MustCompile(`static const IconData (\w+) =\s*IconData\(\s*(0x[0-9a-fA-F]+)`)
	iconUse  = regexp.MustCompile(`\bIcons\.(\w+)`)
)

// cmapCodepoints gives the code points an OpenType font maps, from its cmap
// table (formats 4 and 12). A font cut short is an error, not a short answer.
func cmapCodepoints(data []byte) (points map[uint32]bool, err error) {
	defer func() {
		if recover() != nil {
			points, err = nil, errors.New("the font ends before its tables do")
		}
	}()
	data = data[:len(data):len(data)] // no reading past the end into what the slice was cut from
	var cmap []byte
	for i := 0; i < int(be.Uint16(data[4:])); i++ {
		rec := data[12+16*i : 28+16*i]
		if string(rec[:4]) == "cmap" {
			cmap = data[be.Uint32(rec[8:]):][:be.Uint32(rec[12:])]
		}
	}
	if cmap == nil {
		return nil, errors.New("the font has no cmap table")
	}
	points = map[uint32]bool{}
	for i := 0; i < int(be.Uint16(cmap[2:])); i++ {
		sub := cmap[be.Uint32(cmap[8+8*i:]):]
		switch be.Uint16(sub) {
		case 4:
			seg := int(be.Uint16(sub[6:])) / 2
			ends, starts := sub[14:14+2*seg], sub[16+2*seg:16+4*seg]
			for s := 0; s < seg; s++ {
				if from := be.Uint16(starts[2*s:]); from != 0xFFFF {
					for c := uint32(from); c <= uint32(be.Uint16(ends[2*s:])); c++ {
						points[c] = true
					}
				}
			}
		case 12:
			for g := 0; g < int(be.Uint32(sub[12:])); g++ {
				group := sub[16+12*g : 28+12*g]
				for c := be.Uint32(group); c <= be.Uint32(group[4:]); c++ {
					points[c] = true
				}
			}
		}
	}
	return points, nil
}

// check holds the icons the code under lib names against the font of the
// panel built in panel, and says how many there were.
func check(panel, flutterRoot, lib string) (string, error) {
	iconsDart, err := os.ReadFile(filepath.Join(flutterRoot, "packages", "flutter", "lib", "src", "material", "icons.dart"))
	if err != nil {
		return "", errors.New("no Flutter SDK found (give its root, or set FLUTTER_ROOT)")
	}
	code := map[string]uint32{}
	for _, m := range iconData.FindAllStringSubmatch(string(iconsDart), -1) {
		v, _ := strconv.ParseUint(m[2], 0, 32)
		code[m[1]] = uint32(v)
	}
	sources, err := filepath.Glob(filepath.Join(lib, "*.dart"))
	if err != nil || len(sources) == 0 {
		return "", fmt.Errorf("no panel code in %s (run this from the repository's root)", lib)
	}
	sort.Strings(sources)
	used := map[string]string{} // icon -> the first file that names it
	for _, path := range sources {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		for _, m := range iconUse.FindAllStringSubmatch(string(b), -1) {
			if _, seen := used[m[1]]; !seen {
				used[m[1]] = filepath.Base(path)
			}
		}
	}
	font := filepath.Join(panel, "data", "flutter_assets", "fonts", "MaterialIcons-Regular.otf")
	data, err := os.ReadFile(font)
	if err != nil {
		return "", fmt.Errorf("no icon font at %s", font)
	}
	have, err := cmapCodepoints(data)
	if err != nil {
		return "", fmt.Errorf("%s: %v", font, err)
	}
	var unknown, missing []string
	for icon, file := range used {
		if c, ok := code[icon]; !ok {
			unknown = append(unknown, icon)
		} else if !have[c] {
			missing = append(missing, icon+" in "+file)
		}
	}
	sort.Strings(unknown)
	sort.Strings(missing)
	if len(unknown) > 0 {
		return "", fmt.Errorf("icons.dart does not have: %s", strings.Join(unknown, ", "))
	}
	if len(missing) > 0 {
		return "", fmt.Errorf("%s lacks %d of the %d icons the panel uses (%s): it is an older build's font; "+
			"run `flutter clean` in gui/ and build the panel again", font, len(missing), len(used), strings.Join(missing, ", "))
	}
	return fmt.Sprintf("the panel's font has all %d icons the code names (%d glyphs)", len(used), len(have)), nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./gui/tool/checkicons PANEL_DIR [FLUTTER_ROOT]")
		os.Exit(2)
	}
	root := os.Getenv("FLUTTER_ROOT")
	if len(os.Args) > 2 {
		root = os.Args[2]
	}
	if root == "" {
		if flutter, err := exec.LookPath("flutter"); err == nil {
			if real, err := filepath.EvalSymlinks(flutter); err == nil {
				root = filepath.Dir(filepath.Dir(real))
			}
		}
	}
	said, err := check(os.Args[1], root, filepath.Join("gui", "lib"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkicons:", err)
		os.Exit(1)
	}
	fmt.Println("checkicons:", said)
}
