// Package sse provides a bounded, streaming Server-Sent Events (SSE) parser.
package sse

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/url"
	"strings"
)

// Limits bounds line, event, and total stream byte consumption.
type Limits struct {
	MaxLineBytes       int
	MaxEventBytes      int
	MaxConnectionBytes int64
}

// DefaultLimits returns conservative SSE framing bounds.
func DefaultLimits() Limits {
	return Limits{
		MaxLineBytes:       64 << 10,
		MaxEventBytes:      1 << 20,
		MaxConnectionBytes: 256 << 20,
	}
}

// Event is one dispatched SSE event.
type Event struct {
	Name string
	Data string
}

// ReadBoundedLine reads one newline-terminated line up to maxBytes.
func ReadBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(line)+len(part) > maxBytes {
			return nil, errors.New("SSE line byte limit exceeded")
		}
		line = append(line, part...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// SameOriginResolve resolves ref against baseURL and returns "" if the scheme
// or host differs from baseURL.
func SameOriginResolve(baseURL, ref string) string {
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	parsedRef, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(parsedRef)
	if resolved.Scheme != base.Scheme || !strings.EqualFold(resolved.Host, base.Host) {
		return ""
	}
	return resolved.String()
}

// Reader incrementally parses SSE events from an io.Reader under strict byte bounds.
type Reader struct {
	br              *bufio.Reader
	limits          Limits
	connectionBytes int64
	onBytes         func(int)
}

// NewReader creates a bounded SSE Reader. onBytes, if non-nil, is called whenever
// bytes are read (e.g. to reset an idle timer).
func NewReader(r io.Reader, limits Limits, onBytes func(int)) *Reader {
	if limits.MaxLineBytes <= 0 {
		limits.MaxLineBytes = DefaultLimits().MaxLineBytes
	}
	if limits.MaxEventBytes <= 0 {
		limits.MaxEventBytes = DefaultLimits().MaxEventBytes
	}
	if limits.MaxConnectionBytes <= 0 {
		limits.MaxConnectionBytes = DefaultLimits().MaxConnectionBytes
	}
	bufSize := limits.MaxLineBytes
	if bufSize > 64<<10 {
		bufSize = 64 << 10
	}
	return &Reader{
		br:      bufio.NewReaderSize(r, bufSize),
		limits:  limits,
		onBytes: onBytes,
	}
}

// Next reads and returns the next complete SSE Event, or io.EOF / error.
func (r *Reader) Next() (Event, error) {
	var eventName string
	var data bytes.Buffer

	for {
		lineBytes, err := ReadBoundedLine(r.br, r.limits.MaxLineBytes)
		r.connectionBytes += int64(len(lineBytes))
		if r.connectionBytes > r.limits.MaxConnectionBytes {
			return Event{}, errors.New("SSE connection byte limit exceeded")
		}
		if len(lineBytes) > 0 && r.onBytes != nil {
			r.onBytes(len(lineBytes))
		}
		line := strings.TrimRight(string(lineBytes), "\r\n")
		switch {
		case line == "":
			if data.Len() > 0 {
				return Event{
					Name: eventName,
					Data: strings.TrimRight(data.String(), "\n"),
				}, nil
			}
			eventName = ""
		case strings.HasPrefix(line, ":"):
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			value := strings.TrimPrefix(line[len("data:"):], " ")
			additional := len(value)
			if data.Len() > 0 {
				additional++
			}
			if data.Len()+additional > r.limits.MaxEventBytes {
				return Event{}, errors.New("SSE event byte limit exceeded")
			}
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(value)
		}
		if err != nil {
			return Event{}, err
		}
	}
}
