//menu.go  CORVUS start menu
// Plain corvus in a terminal lands here. Picks the same things you could have typed.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Madis-O/CORVUS/live"
	"github.com/Madis-O/CORVUS/ui"
)

// nothing in it = exit
func menu() (o options, err error) {
	for {
		pick, ok := ui.Select("Action", []ui.Item{
			{Label: "Scan a folder", Desc: "Find the chains in your k8s yaml", Value: "scan"},
			{Label: "Prove a cluster", Desc: "Verify every hop read-only (PROVEN / LIKELY / BLOCKED)", Value: "prove"},
			{Label: "Scan + ask cluster", Desc: "Check your yaml against a real cluster", Value: "ask"},
			{Label: "Scan a cluster", Desc: "No yaml, straight from the real thing, only reads", Value: "live"},
			{Label: "Update CORVUS", Desc: "Pull and rebuild the latest commit from GitHub", Value: "update"},
			{Label: "Color theme", Desc: "dark, light or mono", Value: "theme"},
			{Label: "Exit"},
		})
		if !ok || pick == "" {
			return o, nil
		}
		if pick == "theme" {
			if err := pickTheme(); err != nil {
				return o, err
			}
			continue
		}
		if pick == "update" {
			if runUpdate(false) {
				return o, nil
			}
			continue
		}
		context := ""
		if pick != "scan" {
			if context, err = pickCluster(); err != nil {
				return o, err
			}
			if context == "" {
				continue
			}
		}
		if pick == "prove" {
			o.Live, o.Prove = context, context
			return o, nil
		}
		if pick == "live" {
			o.Live = context
			return o, nil
		}
		if dir, ok := askDir(); ok {
			o.Dir, o.Ask = dir, context
			return o, nil
		}
	}
}

func pickCluster() (string, error) {
	names, err := live.Contexts()
	if err != nil {
		return "", err
	}
	title := "Which cluster (only looks, changes nothing)"
	if len(names) == 0 {
		title = "kubectl doesnt know any clusters yet"
	}
	var items []ui.Item
	for _, n := range names {
		items = append(items, ui.Item{Label: ui.Clean(n), Value: n})
	}
	pick, _ := ui.Select(title, append(items, ui.Item{Label: "← Back"}))
	return pick, nil
}

func pickTheme() error {
	pick, ok := ui.Select("Color theme (NO_COLOR always wins)", []ui.Item{
		{Label: "dark", Desc: "For dark terminals", Value: "dark"},
		{Label: "light", Desc: "For light or glary screens", Value: "light"},
		{Label: "mono", Desc: "No colors, just text", Value: "mono"},
		{Label: "← Back"},
	})
	if !ok || pick == "" {
		return nil
	}
	if err := ui.SetTheme(pick); err != nil {
		return err
	}
	return settings{Theme: pick}.save()
}

func askDir() (string, bool) {
	title := "Folder with k8s yaml ('.' for here, esc to go back):"
	for {
		dir, ok := ui.Ask(title)
		if !ok {
			return "", false
		}
		dir = strings.Trim(dir, `"'`) // windows adds quotes when you copy a path
		if _, err := os.Stat(dir); err != nil {
			title = fmt.Sprintf("Cant find %s, try again (esc to go back):", ui.Clean(dir))
			continue
		}
		return dir, true
	}
}

// ~ for home, so your name isnt in every screenshot
func shortDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	if home, err := os.UserHomeDir(); err == nil {
		if rest, ok := strings.CutPrefix(abs, home); ok {
			return "~" + rest
		}
	}
	return abs
}
