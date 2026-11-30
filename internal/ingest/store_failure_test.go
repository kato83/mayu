package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kato83/mayu/internal/fetcher"
	"github.com/kato83/mayu/internal/model"
	"github.com/kato83/mayu/internal/parser"
	"github.com/kato83/mayu/internal/store"
)

// failingStore is a store whose UpsertBatch always fails. Only the methods
// used by DeltaImport are implemented; calling anything else panics (nil
// embedded interface), which is what we want in a focused unit test.
type failingStore struct {
	store.Store
	state *store.SyncState
	err   error
}

func (s *failingStore) GetSyncState(context.Context, string) (*store.SyncState, error) {
	return s.state, nil
}

func (s *failingStore) UpsertBatch(context.Context, []*model.Vulnerability) error { return s.err }

// TestDeltaImport_StoreFailureDoesNotHang guards against a deadlock where a
// failing store worker left the producer blocked forever on the batch channel
// (and DeltaImport never returned or reported the error).
func TestDeltaImport_StoreFailureDoesNotHang(t *testing.T) {
	data, err := os.ReadFile("../../testdata/GO-2024-2687.json")
	if err != nil {
		t.Fatalf("read test data: %v", err)
	}

	// Many modified entries so that the producer outruns the (failing) consumers
	// and has to block on the bounded batch channel.
	const n = 300
	mod := time.Date(2024, 8, 15, 0, 5, 0, 0, time.UTC).Format(time.RFC3339)
	var csv strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&csv, "%s,GO-2024-%04d\n", mod, i)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/Go/modified_id.csv":
			_, _ = w.Write([]byte(csv.String()))
		case strings.HasSuffix(r.URL.Path, ".json"):
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	wantErr := errors.New("simulated deadlock / connection reset")
	st := &failingStore{
		state: &store.SyncState{
			Source:       "Go",
			LastSyncedAt: time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339),
		},
		err: wantErr,
	}

	ing := New(fetcher.New(fetcher.WithBaseURL(server.URL)), parser.New(), st,
		WithBatchSize(2), WithStoreWorkers(1))

	type result struct {
		stats *Stats
		err   error
	}
	done := make(chan result, 1)
	go func() {
		stats, err := ing.DeltaImport(context.Background(), "Go")
		done <- result{stats, err}
	}()

	select {
	case res := <-done:
		if res.err == nil || !errors.Is(res.err, wantErr) {
			t.Fatalf("DeltaImport error = %v, want it to wrap %v", res.err, wantErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("DeltaImport hung after the store failed (producer blocked on batch channel)")
	}
}

// TestStreamParseAndStore_StoreFailureDoesNotHang is the FullImport-side
// counterpart of the test above.
func TestStreamParseAndStore_StoreFailureDoesNotHang(t *testing.T) {
	data, err := os.ReadFile("../../testdata/GO-2024-2687.json")
	if err != nil {
		t.Fatalf("read test data: %v", err)
	}

	wantErr := errors.New("simulated store failure")
	ing := New(fetcher.New(), parser.New(), &failingStore{err: wantErr},
		WithBatchSize(2), WithStoreWorkers(1))

	entries := make(chan fetcher.ZipEntry)
	errCh := make(chan error, 1)
	go func() {
		defer close(entries)
		for i := 0; i < 300; i++ {
			select {
			case entries <- fetcher.ZipEntry{Name: fmt.Sprintf("GO-2024-%04d", i), Data: data}:
			case <-time.After(15 * time.Second):
				return // nobody is reading any more; avoid leaking this goroutine
			}
		}
		errCh <- nil
	}()

	done := make(chan error, 1)
	go func() {
		_, _, _, err := ing.streamParseAndStore(context.Background(), entries, errCh, 300, "Go")
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, wantErr) {
			t.Fatalf("streamParseAndStore error = %v, want it to wrap %v", err, wantErr)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("streamParseAndStore hung after the store failed (producer blocked on batch channel)")
	}
}
