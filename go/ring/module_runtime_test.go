package ring

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fakeModuleRing struct {
	mu        sync.Mutex
	input     []Event
	replies   []Event
	budget    uint32
	heartbeat uint64
}

func (f *fakeModuleRing) Poll() (Event, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.input) == 0 {
		return Event{}, false, nil
	}
	event := f.input[0]
	f.input = f.input[1:]
	return event, true, nil
}

func (f *fakeModuleRing) ReplyFragment(kind uint32, correlation uint64, payload []byte, more bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	flags := uint16(FReply)
	if more {
		flags |= FMore
	}
	f.replies = append(f.replies, Event{Frame: Frame{HdrFlags: flags, EventKind: kind,
		CorrelationID: correlation}, Payload: append([]byte(nil), payload...)})
	return nil
}

func (f *fakeModuleRing) Heartbeat(now uint64)       { f.heartbeat = now }
func (f *fakeModuleRing) EpochChanged() bool         { return false }
func (f *fakeModuleRing) moduleInlineBudget() uint32 { return f.budget }

func moduleRequestEvent(t *testing.T, kind uint32, correlation uint64, message ModuleMessage,
	body []byte, more bool) Event {
	t.Helper()
	payload := make([]byte, ModuleMessageHeaderLen+len(body))
	message.BodyLen = uint32(len(body))
	if _, err := message.Encode(payload); err != nil {
		t.Fatal(err)
	}
	copy(payload[ModuleMessageHeaderLen:], body)
	flags := uint16(FRequest)
	if more {
		flags |= FMore
	}
	return Event{Frame: Frame{HdrFlags: flags, EventKind: kind, PrincipalRef: 70,
		CorrelationID: correlation},
		Payload: payload}
}

func waitModuleReplies(t *testing.T, fake *fakeModuleRing, count int) []Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fake.mu.Lock()
		if len(fake.replies) >= count {
			result := append([]Event(nil), fake.replies...)
			fake.mu.Unlock()
			return result
		}
		fake.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d module replies", count)
	return nil
}

func TestGoModuleRuntimeFragmentedRoundTrip(t *testing.T) {
	const kind uint32 = 5889
	request := bytes.Repeat([]byte("go-module-"), 19)
	message := ModuleMessage{Operation: ModuleOpInvoke, StageID: 1, TraceID: 77}
	fake := &fakeModuleRing{budget: 72}
	fake.input = []Event{
		moduleRequestEvent(t, kind, 9, message, request[:80], true),
		moduleRequestEvent(t, kind, 9, message, request[80:], false),
	}
	config := ModuleProcessConfig{SocketPath: "/unused", ModuleName: "go-test",
		PrincipalClass: 1, PrincipalRef: 7, Stages: []ModuleStage{{EventKind: kind, StageID: 1}},
		Handler: func(invocation ModuleInvocation, body []byte) ([]byte, ModuleStatus) {
			if invocation.StageID != 1 || invocation.TraceID != 77 || invocation.PrincipalClass != 1 ||
				invocation.PrincipalRef != 70 || !bytes.Equal(body, request) {
				return nil, ModuleStatusInvalidRequest
			}
			return append([]byte(nil), body...), ModuleStatusOK
		}}
	stages, err := validateModuleConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runModuleClient(ctx, config, stages, fake) }()
	wantFragments := (len(request) + int(fake.budget) - ModuleMessageHeaderLen - 1) /
		(int(fake.budget) - ModuleMessageHeaderLen)
	replies := waitModuleReplies(t, fake, wantFragments)
	var response []byte
	for i, event := range replies {
		message, err := DecodeModuleMessage(event.Payload)
		if err != nil || message.Operation != ModuleOpResult || message.Status != ModuleStatusOK ||
			message.StageID != 1 || message.TraceID != 77 {
			t.Fatalf("reply %d: %#v, %v", i, message, err)
		}
		response = append(response, event.Payload[ModuleMessageHeaderLen:]...)
		if i+1 < len(replies) && event.Frame.HdrFlags&FMore == 0 {
			t.Fatalf("reply %d ended fragmented response early", i)
		}
	}
	if replies[len(replies)-1].Frame.HdrFlags&FMore != 0 || !bytes.Equal(response, request) {
		t.Fatal("fragmented Go module response mismatch")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestGoModuleRuntimeCancellationAndCapabilityAbsent(t *testing.T) {
	const kind uint32 = 6401
	message := ModuleMessage{Operation: ModuleOpInvoke, StageID: 1, TraceID: 91}
	fake := &fakeModuleRing{budget: 128}
	fake.input = []Event{
		moduleRequestEvent(t, kind, 12, message, []byte("wait"), false),
		{Frame: Frame{HdrFlags: FCancel, EventKind: kind, PrincipalRef: 70, CorrelationID: 12}},
	}
	config := ModuleProcessConfig{SocketPath: "/unused", ModuleName: "go-cancel",
		PrincipalClass: 1, PrincipalRef: 9, Stages: []ModuleStage{{EventKind: kind, StageID: 1}},
		Handler: func(invocation ModuleInvocation, _ []byte) ([]byte, ModuleStatus) {
			for !invocation.Cancelled() {
				time.Sleep(time.Millisecond)
			}
			return []byte("must be dropped"), ModuleStatusOK
		}}
	stages, err := validateModuleConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runModuleClient(ctx, config, stages, fake) }()
	replies := waitModuleReplies(t, fake, 1)
	reply, err := DecodeModuleMessage(replies[0].Payload)
	if err != nil || reply.Status != ModuleStatusCancelled || reply.BodyLen != 0 {
		t.Fatalf("cancel reply = %#v, %v", reply, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	absent := &fakeModuleRing{budget: 128, input: []Event{
		moduleRequestEvent(t, kind, 13, message, nil, false),
	}}
	config.Handler = nil
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- runModuleClient(ctx, config, stages, absent) }()
	replies = waitModuleReplies(t, absent, 1)
	reply, err = DecodeModuleMessage(replies[0].Payload)
	if err != nil || reply.Status != ModuleStatusCapabilityAbsent || reply.BodyLen != 0 {
		t.Fatalf("absent reply = %#v, %v", reply, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestGoModuleRuntimeConfigAndBodyLimitMatchC(t *testing.T) {
	if ModuleMessageMaxBody != 16*1024*1024 {
		t.Fatalf("Go max body = %d, want C contract 16777216", ModuleMessageMaxBody)
	}
	_, err := validateModuleConfig(ModuleProcessConfig{SocketPath: "/bus", ModuleName: "bad",
		PrincipalClass: 1, PrincipalRef: 1,
		Stages: []ModuleStage{{EventKind: 1, StageID: 1}, {EventKind: 1, StageID: 2}}})
	if err == nil {
		t.Fatal("accepted duplicate event kind")
	}
}

func TestModuleIdleBackoffCaps(t *testing.T) {
	delay := moduleIdle
	want := []time.Duration{2 * time.Millisecond, 4 * time.Millisecond, 8 * time.Millisecond,
		moduleIdleMax, moduleIdleMax}
	for i, expected := range want {
		delay = nextModuleIdle(delay, moduleIdleMax)
		if delay != expected {
			t.Fatalf("backoff step %d = %v, want %v", i, delay, expected)
		}
	}
}

// socketDir is a short scratch directory for unix sockets. t.TempDir embeds the
// test name, and a long name under a long TMPDIR passes the 108-byte sun_path
// limit, which surfaces as EINVAL instead of the condition under test.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ring")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestConnectModuleWaitsOutStaleSocket(t *testing.T) {
	path := socketDir(t) + "/stale.sock"
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: path}); err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	unix.Close(fd) // Leave a pathname with no listener, as a restarted host can.

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	_, err = connectModule(ctx, ModuleProcessConfig{SocketPath: path})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stale socket attach = %v, want context deadline", err)
	}
}

func TestConnectModuleDoesNotHideMissingSocket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := connectModule(ctx, ModuleProcessConfig{SocketPath: socketDir(t) + "/missing.sock"})
	if !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing socket attach = %v, want ENOENT", err)
	}
}

func TestStandaloneModuleInvocationUsesDeadlineWithoutSyntheticCancellation(t *testing.T) {
	if (ModuleInvocation{StageID: 1}).Cancelled() {
		t.Fatal("standalone invocation was treated as cancelled")
	}
	if !(ModuleInvocation{StageID: 1, DeadlineNS: 1}).Cancelled() {
		t.Fatal("expired standalone invocation was not cancelled")
	}
}

func TestModuleInvocationRemaining(t *testing.T) {
	const limit = time.Second
	if got := (ModuleInvocation{}).Remaining(limit); got != limit {
		t.Fatalf("no deadline remaining = %v, want %v", got, limit)
	}
	if got := (ModuleInvocation{DeadlineNS: 1}).Remaining(limit); got != 0 {
		t.Fatalf("expired deadline remaining = %v, want 0", got)
	}
	now := monotonicNowNS()
	if now == 0 {
		t.Skip("CLOCK_MONOTONIC unavailable")
	}
	got := (ModuleInvocation{DeadlineNS: now + uint64(25*time.Millisecond)}).Remaining(limit)
	if got <= 0 || got > 25*time.Millisecond {
		t.Fatalf("bounded remaining = %v, want (0, 25ms]", got)
	}
}

// A failing handler's reason is logged before the non-OK reply drops it, so the
// rendering has to survive whatever a handler returns -- including a truncated
// or non-UTF8 body.
func TestModuleDetailRendersAnyHandlerBody(t *testing.T) {
	if got := moduleDetail(nil); got != "no detail" {
		t.Fatalf("empty body rendered %q", got)
	}
	if got := moduleDetail([]byte("workdir does not exist")); got != "workdir does not exist" {
		t.Fatalf("short body rendered %q", got)
	}
	long := moduleDetail([]byte(strings.Repeat("x", 400)))
	if len(long) != 303 || !strings.HasSuffix(long, "...") {
		t.Fatalf("long body rendered %d chars: %q", len(long), long)
	}
	if got := moduleDetail([]byte{'o', 'k', 0xff}); got != "ok" {
		t.Fatalf("invalid utf8 rendered %q", got)
	}
}

func TestModulePollCeilingValidation(t *testing.T) {
	config := ModuleProcessConfig{SocketPath: "/bus", ModuleName: "test", PrincipalClass: 1, PrincipalRef: 7,
		Stages: []ModuleStage{{EventKind: 5889, StageID: 1}}}
	for _, interval := range []time.Duration{-time.Nanosecond, time.Microsecond, 11 * time.Millisecond} {
		config.MaxIdlePollInterval = interval
		if _, err := validateModuleConfig(config); !errors.Is(err, ErrModuleConfig) {
			t.Fatalf("invalid interval %v: %v", interval, err)
		}
	}
	for _, interval := range []time.Duration{0, time.Millisecond, 5 * time.Millisecond, 10 * time.Millisecond} {
		config.MaxIdlePollInterval = interval
		if _, err := validateModuleConfig(config); err != nil {
			t.Fatalf("valid interval %v: %v", interval, err)
		}
	}
}

func TestRunHandlerSuppressesBareExpectedStatuses(t *testing.T) {
	var buf bytes.Buffer
	prevOut := log.Writer()
	prevFlags := log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(prevOut)
		log.SetFlags(prevFlags)
	}()

	invoke := func(status ModuleStatus, detail []byte) {
		buf.Reset()
		done := make(chan moduleResult, 1)
		work := &moduleWork{
			eventKind:  7171,
			invocation: ModuleInvocation{StageID: 3},
			cancelled:  &cancelFlag{},
		}
		runHandler(done, work, func(ModuleInvocation, []byte) ([]byte, ModuleStatus) {
			return detail, status
		}, nil)
		res := <-done
		if res.status != status {
			t.Fatalf("status = %d, want %d", res.status, status)
		}
	}

	invoke(ModuleStatusCancelled, nil)
	if buf.Len() != 0 {
		t.Fatalf("bare Cancelled logged unexpectedly: %q", buf.String())
	}

	invoke(ModuleStatusCapabilityAbsent, nil)
	if buf.Len() != 0 {
		t.Fatalf("bare CapabilityAbsent logged unexpectedly: %q", buf.String())
	}

	invoke(ModuleStatusCancelled, []byte("stopped early"))
	if !strings.Contains(buf.String(), "failed with status 2: stopped early") {
		t.Fatalf("Cancelled with detail log = %q", buf.String())
	}

	invoke(ModuleStatusCapabilityAbsent, []byte("missing runner"))
	if !strings.Contains(buf.String(), "failed with status 1: missing runner") {
		t.Fatalf("CapabilityAbsent with detail log = %q", buf.String())
	}

	invoke(ModuleStatusInvalidRequest, nil)
	if !strings.Contains(buf.String(), "failed with status 4: no detail") {
		t.Fatalf("bare InvalidRequest log = %q", buf.String())
	}

	invoke(ModuleStatusInternal, nil)
	if !strings.Contains(buf.String(), "failed with status 5: no detail") {
		t.Fatalf("bare Internal log = %q", buf.String())
	}
}
