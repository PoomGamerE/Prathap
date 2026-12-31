package main

import (
	"strings"
	"testing"
)

func TestPlainRemovesTerminalTricks(t *testing.T) {
	if got := plain("a\x1b[2Jb\r\n\u202ec"); got != "a[2Jbc" {
		t.Errorf("got %q", got)
	}
	if got := plain(strings.Repeat("ก", 500)); len([]rune(got)) != 161 {
		t.Errorf("length %d", len([]rune(got)))
	}
}

func TestBothLanguagesTakeTheSameValues(t *testing.T) {
	for key, entry := range texts {
		if strings.Count(entry.th, "%") != strings.Count(entry.en, "%") || entry.th == "" || entry.en == "" {
			t.Errorf("%s differs between languages", key)
		}
	}
}
