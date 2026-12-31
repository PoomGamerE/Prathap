package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// pairing is all this program stores. The PIN is never kept, not even in memory for longer
// than one signature.
type pairing struct {
	Server    string `json:"server"`
	Token     string `json:"token"`
	Authority string `json:"authority,omitempty"`
}

func pairingFile() (string, error) {
	folder, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(folder, "prathap", "key.json"), nil
}

func loadPairing() *pairing {
	path, err := pairingFile()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var saved pairing
	if json.Unmarshal(data, &saved) != nil || saved.Server == "" || saved.Token == "" {
		return nil
	}
	return &saved
}

func (p *pairing) save() error {
	path, err := pairingFile()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	partial := path + ".new"
	if err := os.WriteFile(partial, data, 0o600); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

func forgetPairing() error {
	path, err := pairingFile()
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
