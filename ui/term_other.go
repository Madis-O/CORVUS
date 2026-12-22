//go:build !linux && !windows

//term_other.go  CORVUS terminal everywhere else
// No menu and no colors, flags still work.

package ui

import (
	"errors"
	"os"
)

func isTerm(*os.File) bool { return false }

func ansi(*os.File) bool { return false }

func size(*os.File) (cols, rows int) { return 80, 24 }

func raw(*os.File) (func(), error) { return nil, errors.New("no menu on this os, use the flags") }
