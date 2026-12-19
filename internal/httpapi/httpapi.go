// Package httpapi is the HTTP interface of "maldoctrace serve": a file comes
// in, its report goes out. It makes no outbound connection and writes
// nothing to disk; the analysis is the same as the command line's.
package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	maldoctrace "github.com/debugactiveprocess/MaldocTrace"
	"github.com/debugactiveprocess/MaldocTrace/export"
	"github.com/debugactiveprocess/MaldocTrace/extractor"
	"github.com/debugactiveprocess/MaldocTrace/report"
)

// Config sets the limits of the service.
type Config struct {
	// MaxSize is the largest input accepted, in bytes.
	MaxSize int64
	// Timeout is the analysis timeout, and the most a request may ask for.
	Timeout time.Duration
	// Workers is the number of analyses that run at once; Queue is how many
	// more requests may wait for a worker before the service answers 503.
	Workers int
	Queue   int
	// Token, when set, must be sent as "Authorization: Bearer <token>".
	Token string
	// Options are the analysis options every request starts from.
	Options maldoctrace.Options
}

func (c *Config) fill() {
	if c.MaxSize <= 0 {
		c.MaxSize = 64 << 20
	}
	if c.Timeout <= 0 {
		c.Timeout = 120 * time.Second
	}
	if c.Workers <= 0 {
		c.Workers = 1
	}
	if c.Queue < 0 {
		c.Queue = 0
	}
}

type server struct {
	cfg   Config
	slots chan struct{} // running analyses
	wait  chan struct{} // running and waiting requests
}

// Handler returns the service:
//
//	POST /analyze   the file as the request body, or as the "file" part of
//	                a multipart form; the report comes back as JSON
//	GET  /health    liveness, with the tool and schema versions
//
// Query parameters of /analyze: format (json, text, stix, misp), name (the
// file name, when the body is the file), password (repeatable), timeout (a
// duration no longer than the service's).
func Handler(cfg Config) http.Handler {
	cfg.fill()
	s := &server{cfg: cfg, slots: make(chan struct{}, cfg.Workers), wait: make(chan struct{}, cfg.Workers+cfg.Queue)}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", s.health)
	mux.HandleFunc("/analyze", s.analyze)
	mux.HandleFunc("/", s.index)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		defer func() {
			if rec := recover(); rec != nil {
				fail(w, http.StatusInternalServerError, "internal error")
			}
		}()
		mux.ServeHTTP(w, r)
	})
}

type apiError struct {
	Error string `json:"error"`
}

func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(apiError{msg})
}

func (s *server) authorised(r *http.Request) bool {
	if s.cfg.Token == "" {
		return true
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.Token)) == 1
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		fail(w, http.StatusNotFound, "not found; the endpoints are POST /analyze and GET /health")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, "MaldocTrace %s\n\nPOST /analyze   file as the body or as the multipart field \"file\"\n                ?format=json|text|stix|misp &name= &password= &timeout=\nGET  /health\n", maldoctrace.Version)
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"status": "ok", "version": maldoctrace.Version, "schema_version": report.SchemaVersion,
		"workers": s.cfg.Workers, "busy": len(s.slots), "max_size": s.cfg.MaxSize,
	})
}

func (s *server) analyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		w.Header().Set("Allow", "POST")
		fail(w, http.StatusMethodNotAllowed, "send the file with POST")
		return
	}
	if !s.authorised(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "missing or wrong bearer token")
		return
	}
	q := r.URL.Query()
	format := q.Get("format")
	if format == "" {
		format = "json"
	}
	switch format {
	case "json", "text", "stix", "misp":
	default:
		fail(w, http.StatusBadRequest, "format must be json, text, stix or misp")
		return
	}
	timeout := s.cfg.Timeout
	if v := q.Get("timeout"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			fail(w, http.StatusBadRequest, "timeout must be a duration such as 30s")
			return
		}
		if d < timeout {
			timeout = d
		}
	}
	// Refuse at once when every worker is busy and the queue is full, before
	// reading the body.
	select {
	case s.wait <- struct{}{}:
		defer func() { <-s.wait }()
	default:
		w.Header().Set("Retry-After", "5")
		fail(w, http.StatusServiceUnavailable, "busy: every worker is taken and the queue is full")
		return
	}
	data, name, status, err := s.readInput(w, r)
	if err != nil {
		fail(w, status, err.Error())
		return
	}
	if n := q.Get("name"); n != "" {
		name = n
	}
	name = baseName(name)
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-r.Context().Done():
		return
	}
	opts := s.cfg.Options
	opts.Timeout = timeout
	if pw := q["password"]; len(pw) > 0 {
		if opts.Limits.MaxInputSize == 0 {
			opts.Limits = extractor.DefaultLimits()
		}
		opts.Limits.Passwords = append(append([]string{}, opts.Limits.Passwords...), pw...)
	}
	// A client that goes away stops its analysis.
	rep := maldoctrace.AnalyzeFromBytes(r.Context(), data, name, opts)
	w.Header().Set("X-MaldocTrace-Verdict", rep.Verdict)
	if format == "text" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, report.RenderText(rep))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	switch format {
	case "stix":
		enc.SetEscapeHTML(false)
		enc.Encode(export.STIX(rep, time.Now()))
	case "misp":
		enc.SetEscapeHTML(false)
		enc.Encode(export.MISP(rep, time.Now()))
	default:
		enc.Encode(rep)
	}
}

// readInput returns the file of a request: the "file" part (or the first
// file part) of a multipart form, else the whole body.
func (s *server) readInput(w http.ResponseWriter, r *http.Request) (data []byte, name string, status int, err error) {
	tooLarge := fmt.Errorf("input larger than the limit of %d bytes", s.cfg.MaxSize)
	read := func(src io.Reader) ([]byte, int, error) {
		b, err := io.ReadAll(io.LimitReader(src, s.cfg.MaxSize+1))
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe) || int64(len(b)) > s.cfg.MaxSize:
			return nil, http.StatusRequestEntityTooLarge, tooLarge
		case err != nil:
			return nil, http.StatusBadRequest, errors.New("cannot read the request body")
		case len(b) == 0:
			return nil, http.StatusBadRequest, errors.New("empty input: send the file as the request body or as the multipart field \"file\"")
		}
		return b, 0, nil
	}
	name = r.Header.Get("X-Filename")
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "multipart/form-data" {
		// The multipart framing of one file is small; a body is the file.
		r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxSize+1)
		data, status, err = read(r.Body)
		return data, name, status, err
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxSize+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, "", http.StatusBadRequest, errors.New("malformed multipart form")
	}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return nil, "", http.StatusBadRequest, errors.New("the multipart form has no file part")
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, "", http.StatusRequestEntityTooLarge, tooLarge
		}
		if err != nil {
			return nil, "", http.StatusBadRequest, errors.New("malformed multipart form")
		}
		if part.FileName() == "" && part.FormName() != "file" {
			continue
		}
		data, status, err = read(part)
		if err != nil {
			return nil, "", status, err
		}
		if fn := part.FileName(); fn != "" {
			name = fn
		}
		return data, name, 0, nil
	}
}

// baseName keeps the last element of a client-supplied name; the name only
// labels the report and helps recognise the format by extension.
func baseName(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	name = path.Base(name)
	if name == "." || name == "/" || name == "" {
		return "input"
	}
	if len(name) > 255 {
		name = name[len(name)-255:]
	}
	return name
}

// Shutdown is the grace period ListenAndServe gives running analyses.
const Shutdown = 10 * time.Second

// NewServer returns an http.Server with the timeouts a service that
// receives files needs: slow headers are cut, bodies and analyses get the
// time the limits allow.
func NewServer(addr string, cfg Config) *http.Server {
	cfg.fill()
	return &http.Server{
		Addr:              addr,
		Handler:           Handler(cfg),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      cfg.Timeout + 5*time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
}
