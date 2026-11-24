package hostsource

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
)

// Puller reads every host's metrics from a pull source. The Community
// edition registers none; the Pro edition registers prometheus and
// influxdb.
type Puller interface {
	// Pull queries src (URL, headers and queries already interpolated)
	// with client and returns one sample per host. now stamps samples the
	// source gives no time for. An error means the source could not be
	// read at all; a host it cannot read is just missing.
	Pull(ctx context.Context, client *http.Client, src config.Source, now time.Time) ([]Sample, error)
}

var (
	pullersMu sync.RWMutex
	pullers   = map[string]Puller{}
)

// RegisterPuller makes p the puller of source type typ. Call it from init.
func RegisterPuller(typ string, p Puller) {
	pullersMu.Lock()
	defer pullersMu.Unlock()
	pullers[typ] = p
}

// PullerFor returns the puller of typ, false when this edition has none.
func PullerFor(typ string) (Puller, bool) {
	pullersMu.RLock()
	defer pullersMu.RUnlock()
	p, ok := pullers[typ]
	return p, ok
}
