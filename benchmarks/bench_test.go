//bench_test.go  In-process speed and memory benchmarks
// Measures how fast CORVUS scans real labs and the full 100-case corpus without any external database.

package benchmarks

import (
	"path/filepath"
	"testing"

	"github.com/Madis-O/CORVUS/scan"
)

func BenchmarkLabChoke(b *testing.B) {
	for b.Loop() {
		r, err := scan.Run(scan.Options{Dir: "../lab/choke"})
		if err != nil || len(r.Chains) != 3 {
			b.Fatalf("unexpected result: %v, chains=%d", err, len(r.Chains))
		}
	}
}

func BenchmarkLabIRSAAdmin(b *testing.B) {
	for b.Loop() {
		r, err := scan.Run(scan.Options{Dir: "../lab/irsa-admin"})
		if err != nil || len(r.Chains) != 1 {
			b.Fatalf("unexpected result: %v, chains=%d", err, len(r.Chains))
		}
	}
}

func BenchmarkFullCorpus(b *testing.B) {
	files, _ := filepath.Glob("../corpus/*/*.yaml")
	if len(files) == 0 {
		b.Fatal("corpus empty")
	}
	b.ResetTimer()
	for b.Loop() {
		for _, f := range files {
			if _, err := scan.Run(scan.Options{Dir: f}); err != nil {
				b.Fatal(err)
			}
		}
	}
}
