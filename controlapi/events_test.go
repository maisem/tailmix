package controlapi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type eventBackend struct {
	Backend
	watch func(context.Context, func(Event) error) error
}

func (b eventBackend) WatchEvents(ctx context.Context, emit func(Event) error) error {
	return b.watch(ctx, emit)
}

func TestEventsHTTP(t *testing.T) {
	change := make(chan struct{})
	done := make(chan struct{})
	backend := eventBackend{watch: func(ctx context.Context, emit func(Event) error) error {
		defer close(done)
		if err := emit(Event{Revision: 1}); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-change:
		}
		if err := emit(Event{Revision: math.MaxUint64}); err != nil {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}}
	server := httptest.NewServer(Handler(backend))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/event-stream" ||
		res.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("stream response = %s, %v", res.Status, res.Header)
	}
	reader := bufio.NewReader(res.Body)
	readFrame := func(want string) {
		t.Helper()
		var frame strings.Builder
		for range 3 {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			frame.WriteString(line)
		}
		if got := frame.String(); got != want {
			t.Fatalf("frame = %q, want %q", got, want)
		}
	}
	readFrame("event: invalidate\ndata: {\"revision\":1}\n\n")
	close(change)
	readFrame("event: invalidate\ndata: {\"revision\":18446744073709551615}\n\n")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stream retained canceled subscriber")
	}
}

func TestEventsOptionalAndHead(t *testing.T) {
	recorder := httptest.NewRecorder()
	Handler(&recordingBackend{}).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/events", nil))
	if !strings.Contains(recorder.Body.String(), `"code":"unsupported"`) {
		t.Fatalf("unsupported response = %s", recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	backend := eventBackend{watch: func(context.Context, func(Event) error) error {
		t.Fatal("HEAD subscribed to events")
		return nil
	}}
	Handler(backend).ServeHTTP(recorder, httptest.NewRequest(http.MethodHead, "/v1/events", nil))
	if recorder.Body.Len() != 0 || recorder.Header().Get("Content-Type") != "text/event-stream" {
		t.Fatalf("HEAD response = %v %q", recorder.Header(), recorder.Body.String())
	}
	recorder = httptest.NewRecorder()
	Handler(backend).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/events", nil))
	if !strings.Contains(recorder.Body.String(), `"code":"unsupported"`) {
		t.Fatalf("unbounded writer response = %s", recorder.Body.String())
	}
}

type failedEventWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *failedEventWriter) SetWriteDeadline(deadline time.Time) error {
	w.deadline = deadline
	return nil
}

func (w *failedEventWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestEventsStopsOnWriteFailure(t *testing.T) {
	w := &failedEventWriter{ResponseRecorder: httptest.NewRecorder()}
	called := false
	backend := eventBackend{watch: func(_ context.Context, emit func(Event) error) error {
		called = true
		err := emit(Event{Revision: 1})
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("emit error = %v", err)
		}
		if d := time.Until(w.deadline); d <= 0 || d > 5*time.Second {
			t.Fatalf("write deadline = %v", d)
		}
		return err
	}}
	Handler(backend).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/events", nil))
	if !called || !w.deadline.IsZero() {
		t.Fatal("stream did not return and clear its write deadline")
	}
}
