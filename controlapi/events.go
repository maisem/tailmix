package controlapi

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// Event invalidates cached control API reads. Revision is process-local, not a
// resumable log cursor. Every subscription starts with an event.
type Event struct {
	Revision uint64 `json:"revision"`
}

// EventBackend optionally supplies revision-only invalidations. WatchEvents
// calls emit serially, initially and after changes, without holding backend
// locks. It may coalesce intermediate revisions and returns when ctx is canceled
// or emit fails. A slow consumer must not block backend changes.
type EventBackend interface {
	WatchEvents(ctx context.Context, emit func(Event) error) error
}

func serveEvents(backend Backend, w http.ResponseWriter, r *http.Request) {
	events, ok := backend.(EventBackend)
	if !ok {
		writeResult(w, nil, NewError("unsupported", "events are unavailable"))
		return
	}
	if _, ok := w.(http.Flusher); !ok {
		writeResult(w, nil, NewError("unsupported", "streaming is unavailable"))
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		writeResult(w, nil, NewError("unsupported", "stream write deadlines are unavailable"))
		return
	}
	defer controller.SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	// Bound writes independently of the daemon's ordinary request timeouts.
	// A stalled reader is disconnected instead of retaining an event backlog.
	_ = events.WatchEvents(r.Context(), func(event Event) error {
		if err := r.Context().Err(); err != nil {
			return err
		}
		if err := controller.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: invalidate\ndata: {\"revision\":%d}\n\n", event.Revision); err != nil {
			return err
		}
		return controller.Flush()
	})
}
