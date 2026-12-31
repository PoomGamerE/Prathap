package main

import (
	"golang.org/x/sys/windows"
)

const utf8 = 65001

func init() {
	// The console otherwise shows Thai as question marks.
	_ = windows.SetConsoleOutputCP(utf8)
	_ = windows.SetConsoleCP(utf8)
}

func systemLanguage() string {
	if languages, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME); err == nil && len(languages) > 0 {
		return languages[0]
	}
	return environmentLanguage()
}
