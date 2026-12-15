package sse

import (
	"io"
	"strings"
	"testing"
)

func TestReaderBasicAndLimits(t *testing.T) {
	stream := ": keepalive\nevent: endpoint\ndata: /messages?id=1\n\ndata: {\"ok\":true}\ndata: line2\n\n"
	r := NewReader(strings.NewReader(stream), DefaultLimits(), nil)

	ev1, err := r.Next()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ev1.Name != "endpoint" || ev1.Data != "/messages?id=1" {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}

	ev2, err := r.Next()
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ev2.Name != "" || ev2.Data != "{\"ok\":true}\nline2" {
		t.Fatalf("unexpected ev2: %+v", ev2)
	}

	if _, err := r.Next(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestSameOriginResolve(t *testing.T) {
	if got := SameOriginResolve("https://api.example.com/sse", "/msg?a=1"); got != "https://api.example.com/msg?a=1" {
		t.Fatalf("unexpected resolved URL: %q", got)
	}
	if got := SameOriginResolve("https://api.example.com/sse", "https://evil.example.com/msg"); got != "" {
		t.Fatalf("expected empty for cross-origin, got %q", got)
	}
}
