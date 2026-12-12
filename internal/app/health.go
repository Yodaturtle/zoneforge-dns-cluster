package app

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// handleLive answers whether the process itself is alive. Nothing else - if
// this ever started checking dependencies, an unrelated outage would make
// Docker restart a perfectly working container.
func (s *Server) handleLive(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.build.Version})
}

// handleReady checks local operating capability only: key material in memory
// and a writable data directory. Reachability of individual PowerDNS nodes is
// deliberately excluded, because a single unreachable name server must not
// mark this container unready and trigger a restart loop.
func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	checks := map[string]string{}
	ready := true

	if len(s.cfg.MasterKey) >= 32 {
		checks["master_key"] = "ok"
	} else {
		checks["master_key"] = "missing"
		ready = false
	}

	if err := checkWritable(s.cfg.DataDir); err != nil {
		checks["data_dir"] = err.Error()
		ready = false
	} else {
		checks["data_dir"] = "ok"
	}

	if s.deps.DB == nil {
		checks["database"] = "not_configured"
		ready = false
	} else if err := s.deps.DB.Healthy(r.Context()); err != nil {
		// Reported as a plain state, not with the driver error text: the DSN
		// can contain host names that do not belong in an unauthenticated
		// response.
		checks["database"] = "unavailable"
		ready = false
	} else {
		checks["database"] = "ok"
	}

	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{
		"status": map[bool]string{true: "ready", false: "not_ready"}[ready],
		"checks": checks,
	})
}

// checkWritable verifies the volume is actually writable by the runtime user.
// A read-only mount or a volume owned by root is the classic first-run
// failure, and it is far cheaper to detect here than three screens later.
func checkWritable(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("unavailable: %v", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("not a directory")
	}

	probe := filepath.Join(dir, fmt.Sprintf(".write-probe-%d", time.Now().UnixNano()))
	f, err := os.Create(probe)
	if err != nil {
		return fmt.Errorf("not writable: %v", err)
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return nil
}
