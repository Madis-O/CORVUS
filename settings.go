//settings.go  CORVUS saved settings
// ~/.corvus.json, only the theme for now. A flag you type yourself always wins.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

type settings struct {
	Theme string `json:"theme"`
}

func settingsPath() (string, error) {
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".corvus.json"), err
}

func loadSettings() (settings, error) {
	s := settings{Theme: "dark"}
	path, err := settingsPath()
	if err != nil {
		return s, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("bad json in %s: %w", path, err)
	}
	return s, nil
}

func (s settings) save() error {
	path, err := settingsPath()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}
