//main_test.go  CLI flag parsing and option helper tests

package main

import (
	"flag"
	"io"
	"slices"
	"testing"
)

func TestParseFlagsAnywhere(t *testing.T) {
	fs := flag.NewFlagSet("corvus", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	prove := fs.String("prove", "", "")
	fail := fs.String("fail", "", "")
	check := fs.Bool("check", false, "")

	words, err := parse(fs, []string{"run", "./infra", "--prove", "prod-ctx", "--fail", "proven"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(words, []string{"run", "./infra"}) {
		t.Errorf("want [run ./infra], got %v", words)
	}
	if *prove != "prod-ctx" || *fail != "proven" || *check {
		t.Errorf("unexpected flags: prove=%q fail=%q check=%v", *prove, *fail, *check)
	}

	fs2 := flag.NewFlagSet("corvus", flag.ContinueOnError)
	fs2.SetOutput(io.Discard)
	check2 := fs2.Bool("check", false, "")
	words2, err := parse(fs2, []string{"update", "--check"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(words2, []string{"update"}) || !*check2 {
		t.Errorf("want words=[update] check=true, got %v %v", words2, *check2)
	}
}
