package supervisor

import (
	"context"
	"testing"
)

func TestRunRejectsRelativeSocket(t *testing.T) {
	err := Run(context.Background(), Config{Socket: "relative.sock"}, nil)
	if err == nil {
		t.Fatal("expected error for relative socket path")
	}
}

func TestRunCancelledReturnsNil(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, Config{Socket: "/tmp/nonexistent-ouro-sup.sock"}, []Module{{ID: "a", Executable: "/bin/true"}}); err != nil {
		t.Fatalf("expected nil on pre-cancelled ctx, got %v", err)
	}
}
