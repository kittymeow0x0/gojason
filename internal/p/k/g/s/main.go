package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	cc "github.com/kittymeow0x0/gojason/internal/p/k/g/c"
	ui "github.com/kittymeow0x0/gojason/internal/p/k/g/u"
)

const cookieName = "sid"

type config struct {
	addr  string
	cert  string
	key   string
	user  string
	pass  string
	token string
}

type session struct {
	user    string
	expires time.Time
}

type attemptInfo struct {
	fails       int
	since       time.Time
	lockedUntil time.Time
}

type cmd struct {
	ID          string `json:"id"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

type rsp struct {
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
	Body    []byte              `json:"body,omitempty"`
}

type reg struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	User string `json:"user"`
}

type node struct {
	id      string
	host    string
	user    string
	ip      string
	mu      sync.Mutex
	last    time.Time
	polls   int
	queue   chan *cmd
	pending map[string]chan rsp
}

type view struct {
	ID       string `json:"id"`
	Host     string `json:"host"`
	User     string `json:"user"`
	IP       string `json:"ip"`
	Online   bool   `json:"online"`
	LastSeen string `json:"last_seen"`
}

type dlInfo struct {
	path    string
	name    string
	created time.Time
}

type ap struct {
	cfg      config
	mu       sync.Mutex
	sessions map[string]session
	agents   map[string]*node
	attempts map[string]*attemptInfo
	dls      map[string]dlInfo
}

var loginTmpl = template.Must(template.New("login").Parse(lh))

func ev(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func lcfg() (config, error) {
	pass := os.Getenv("APP_PASS")
	if pass == "" {
		if file := strings.TrimSpace(os.Getenv("APP_PASS_FILE")); file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				return config{}, fmt.Errorf("reading password file: %w", err)
			}
			pass = strings.TrimSpace(string(b))
		}
	}
	if pass == "" {
		return config{}, fmt.Errorf("APP_PASS or APP_PASS_FILE is required")
	}
	user := ev("APP_USER", "")
	if user == "" {
		return config{}, fmt.Errorf("APP_USER is required")
	}
	return config{
		addr:  ev("APP_ADDR", ":8443"),
		cert:  ev("APP_CERT", "cert.pem"),
		key:   ev("APP_KEY", "key.pem"),
		user:  user,
		pass:  pass,
		token: ev("APP_AGENT_TOKEN", cc.AgentToken),
	}, nil
}

func nap(cfg config) *ap {
	return &ap{
		cfg:      cfg,
		sessions: make(map[string]session),
		agents:   make(map[string]*node),
		attempts: make(map[string]*attemptInfo),
		dls:      make(map[string]dlInfo),
	}
}

func main() {
	cfg, err := lcfg()
	if err != nil {
		log.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(cfg.cert, cfg.key)
	if err != nil {
		log.Fatal(err)
	}
	a := nap(cfg)
	mux := a.routes()
	srv := &http.Server{
		Addr:              cfg.addr,
		Handler:           sh(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
	}
	ln, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on https://%s", cfg.addr)
	log.Fatal(srv.Serve(tls.NewListener(ln, srv.TLSConfig)))
}

func (a *ap) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", a.h1)
	mux.HandleFunc("/logout", a.ra(a.h2))
	mux.HandleFunc("/", a.ra(a.h3))
	mux.HandleFunc("/api/agents", a.ra(a.h4))
	mux.HandleFunc("/api/proxy", a.ra(a.h5))
	mux.HandleFunc("/sync/upload", a.hu)
	mux.HandleFunc("/dl/", a.ra(a.hdl))
	mux.HandleFunc("/sync/register", a.h6)
	mux.HandleFunc("/sync/poll", a.h7)
	mux.HandleFunc("/sync/result", a.h8)
	return mux
}

func sh(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func se(a, b string) bool {
	x := sha256.Sum256([]byte(a))
	y := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(x[:], y[:]) == 1
}

func rid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cip(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func so(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true
	}
	return origin == "https://"+r.Host
}

func wj(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (a *ap) cs1(w http.ResponseWriter, user string) {
	token := rid() + rid()
	now := time.Now()
	a.mu.Lock()
	for k, s := range a.sessions {
		if now.After(s.expires) {
			delete(a.sessions, k)
		}
	}
	a.sessions[token] = session{user: user, expires: now.Add(12 * time.Hour)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   43200,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *ap) cu(r *http.Request) (string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return "", false
	}
	if time.Now().After(s.expires) {
		delete(a.sessions, c.Value)
		return "", false
	}
	return s.user, true
}

func (a *ap) ra(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := a.cu(r); !ok {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			} else {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
			}
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (a *ap) al(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	info := a.attempts[ip]
	if info == nil {
		return true
	}
	if now.Sub(info.since) > 10*time.Minute {
		delete(a.attempts, ip)
		return true
	}
	return !now.Before(info.lockedUntil)
}

func (a *ap) fl(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if len(a.attempts) > 1024 {
		for k, v := range a.attempts {
			if now.Sub(v.since) > 10*time.Minute {
				delete(a.attempts, k)
			}
		}
	}
	info := a.attempts[ip]
	if info == nil || now.Sub(info.since) > 10*time.Minute {
		info = &attemptInfo{since: now}
		a.attempts[ip] = info
	}
	info.fails++
	if info.fails >= 8 {
		info.fails = 0
		info.lockedUntil = now.Add(2 * time.Minute)
		info.since = now
	}
}

func (a *ap) ol(ip string) {
	a.mu.Lock()
	delete(a.attempts, ip)
	a.mu.Unlock()
}

func rl(w http.ResponseWriter, status int, errMsg, user string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = loginTmpl.Execute(w, struct {
		Error string
		User  string
	}{Error: errMsg, User: user})
}

func (a *ap) h1(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/login" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if _, ok := a.cu(r); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		rl(w, http.StatusOK, "", "")
	case http.MethodPost:
		if !so(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ip := cip(r)
		if !a.al(ip) {
			rl(w, http.StatusTooManyRequests, "Too many attempts. Try again later.", "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		_ = r.ParseForm()
		user := r.FormValue("username")
		pass := r.FormValue("password")
		userOK := se(user, a.cfg.user)
		passOK := se(pass, a.cfg.pass)
		if !userOK || !passOK {
			a.fl(ip)
			rl(w, http.StatusUnauthorized, "Invalid username or password.", "")
			return
		}
		a.ol(ip)
		a.cs1(w, user)
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *ap) h2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie(cookieName); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

func (a *ap) h3(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, ui.HTML)
}

func (a *ap) h4(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now()
	list := make([]view, 0)
	a.mu.Lock()
	for id, ag := range a.agents {
		ag.mu.Lock()
		last := ag.last
		polls := ag.polls
		host, user, ip := ag.host, ag.user, ag.ip
		ag.mu.Unlock()
		if polls == 0 && now.Sub(last) > 20*time.Second {
			delete(a.agents, id)
			continue
		}
		list = append(list, view{
			ID:       id,
			Host:     host,
			User:     user,
			IP:       ip,
			Online:   polls > 0 || now.Sub(last) < 5*time.Second,
			LastSeen: last.Format(time.RFC3339),
		})
	}
	a.mu.Unlock()
	sort.Slice(list, func(i, j int) bool {
		if list[i].Online != list[j].Online {
			return list[i].Online
		}
		if list[i].Host != list[j].Host {
			return list[i].Host < list[j].Host
		}
		return list[i].ID < list[j].ID
	})
	wj(w, list)
}

func (a *ap) ga(id string) *node {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.agents[id]
}

func (a *ap) cat(r *http.Request) bool {
	return se(r.Header.Get("X-Sync-Token"), a.cfg.token)
}

func vai(id string) bool {
	if len(id) < 4 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func cl(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func (a *ap) h6(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.cat(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var reg reg
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reg); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !vai(reg.ID) {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	now := time.Now()
	a.mu.Lock()
	ag := a.agents[reg.ID]
	if ag == nil {
		ag = &node{
			id:      reg.ID,
			queue:   make(chan *cmd, 64),
			pending: make(map[string]chan rsp),
		}
		a.agents[reg.ID] = ag
	}
	a.mu.Unlock()
	ag.mu.Lock()
	ag.host = cl(reg.Host, 96)
	ag.user = cl(reg.User, 64)
	ag.ip = cip(r)
	ag.last = now
	ag.mu.Unlock()
	wj(w, map[string]any{"ok": true})
}

func (a *ap) h7(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.cat(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ag := a.ga(r.URL.Query().Get("id"))
	if ag == nil {
		http.Error(w, "unknown agent", http.StatusNotFound)
		return
	}
	ag.mu.Lock()
	ag.polls++
	ag.last = time.Now()
	ag.mu.Unlock()
	defer func() {
		ag.mu.Lock()
		ag.polls--
		ag.last = time.Now()
		ag.mu.Unlock()
	}()
	select {
	case cmd := <-ag.queue:
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(cmd)
	case <-time.After(20 * time.Second):
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
	}
}

func (a *ap) h8(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.cat(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ag := a.ga(r.URL.Query().Get("id"))
	if ag == nil {
		http.Error(w, "unknown agent", http.StatusNotFound)
		return
	}
	var resp rsp
	if err := json.NewDecoder(io.LimitReader(r.Body, 200<<20)).Decode(&resp); err != nil {
		http.Error(w, "bad response", http.StatusBadRequest)
		return
	}
	reqID := r.URL.Query().Get("req")
	ag.mu.Lock()
	ch := ag.pending[reqID]
	delete(ag.pending, reqID)
	ag.last = time.Now()
	ag.mu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *ap) h5(w http.ResponseWriter, r *http.Request) {
	agentID := r.URL.Query().Get("agent")
	localPath := r.URL.Query().Get("path")
	if agentID == "" || localPath == "" {
		http.Error(w, "missing agent or path", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(localPath, "/") {
		localPath = "/" + localPath
	}
	var body []byte
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, 128<<20)
		var err error
		body, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	ag := a.ga(agentID)
	if ag == nil {
		http.Error(w, "agent not connected", http.StatusNotFound)
		return
	}
	reqID := rid()
	cmd := &cmd{
		ID:          reqID,
		Method:      r.Method,
		Path:        localPath,
		ContentType: r.Header.Get("Content-Type"),
		Body:        body,
	}
	respCh := make(chan rsp, 1)
	ag.mu.Lock()
	ag.pending[reqID] = respCh
	ag.mu.Unlock()
	defer func() {
		ag.mu.Lock()
		delete(ag.pending, reqID)
		ag.mu.Unlock()
	}()
	select {
	case ag.queue <- cmd:
	case <-time.After(5 * time.Second):
		http.Error(w, "agent busy", http.StatusServiceUnavailable)
		return
	case <-r.Context().Done():
		return
	}
	select {
	case resp := <-respCh:
		for k, vals := range resp.Headers {
			switch http.CanonicalHeaderKey(k) {
			case "Content-Length", "Connection", "Transfer-Encoding", "Trailer", "Upgrade":
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		if resp.Status < 100 || resp.Status > 599 {
			resp.Status = http.StatusBadGateway
		}
		w.WriteHeader(resp.Status)
		_, _ = w.Write(resp.Body)
	case <-time.After(300 * time.Second):
		http.Error(w, "agent timeout", http.StatusGatewayTimeout)
	case <-r.Context().Done():
	}
}

func (a *ap) hu(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.cat(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "" || name == "." || name == string(filepath.Separator) {
		name = "download.zip"
	}
	tmp, err := os.CreateTemp("", "rhdl-*")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tmpName := tmp.Name()
	n, err := io.Copy(tmp, r.Body)
	cerr := tmp.Close()
	if err != nil || cerr != nil {
		_ = os.Remove(tmpName)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		} else {
			http.Error(w, cerr.Error(), http.StatusInternalServerError)
		}
		return
	}
	id := rid()
	now := time.Now()
	a.mu.Lock()
	for k, d := range a.dls {
		if now.Sub(d.created) > time.Hour {
			_ = os.Remove(d.path)
			delete(a.dls, k)
		}
	}
	a.dls[id] = dlInfo{path: tmpName, name: name, created: now}
	a.mu.Unlock()
	wj(w, map[string]any{"id": id, "name": name, "size": n})
}

func (a *ap) hdl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/dl/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	a.mu.Lock()
	info, ok := a.dls[id]
	a.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(info.path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	if info.name != "" {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": info.name}))
	}
	http.ServeContent(w, r, info.name, info.created, f)
}

const lh = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Console — Sign in</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%236c8cff'/%3E%3Cpath d='M9 10l7 6-7 6M18 22h6' fill='none' stroke='%230a1020' stroke-width='2.6' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
:root{--bg:#070a0f;--panel:#0e131b;--line:rgba(255,255,255,.09);--text:#e9eef6;--muted:#8b98ac;--accent:#6c8cff;--accent-2:#5877f0;--bad:#ff9aa4}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{
  display:grid;place-items:center;min-height:100%;
  background:
    radial-gradient(900px 560px at 20% -10%,rgba(108,140,255,.14),transparent 60%),
    radial-gradient(700px 480px at 100% 100%,rgba(53,211,154,.06),transparent 55%),
    var(--bg);
  color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;
  -webkit-font-smoothing:antialiased;padding:20px;
}
.card{
  width:min(380px,100%);background:rgba(14,19,27,.92);border:1px solid var(--line);border-radius:16px;
  padding:30px 28px 26px;box-shadow:0 28px 80px rgba(0,0,0,.58),0 1px 0 rgba(255,255,255,.045) inset;
  backdrop-filter:blur(12px);
}
.logo{
  width:42px;height:42px;border-radius:12px;margin-bottom:18px;display:grid;place-items:center;
  background:linear-gradient(140deg,#7b98ff,#4d6df0 60%,#4660d6);
  box-shadow:0 0 0 1px rgba(255,255,255,.12) inset,0 10px 26px rgba(76,105,240,.34);color:#fff;
}
.logo svg{width:22px;height:22px;display:block}
h1{font-size:20px;line-height:1.2;margin:0 0 5px;font-weight:650;letter-spacing:-.01em}
.sub{margin:0 0 22px;color:var(--muted);font-size:13px}
.err{margin:0 0 14px;padding:10px 12px;border-radius:10px;border:1px solid #6a2d35;background:#251317;color:var(--bad);font-size:12.5px}
label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);font-weight:650;margin:14px 0 7px}
input{
  width:100%;background:#0a0e14;border:1px solid var(--line);border-radius:10px;color:var(--text);
  padding:11px 12px;font:inherit;outline:none;transition:border-color .15s,box-shadow .15s,background .15s;
}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(108,140,255,.15);background:#0b1017}
button{
  width:100%;margin-top:22px;background:linear-gradient(180deg,#7695ff,#5d7df5);border:1px solid rgba(255,255,255,.15);
  border-radius:10px;color:#071023;font:inherit;font-weight:650;padding:11px 14px;cursor:pointer;
  box-shadow:0 8px 22px rgba(83,113,240,.24),0 1px 0 rgba(255,255,255,.18) inset;transition:filter .15s,transform .1s;
}
button:hover{filter:brightness(1.07)}
button:active{transform:translateY(1px)}
.foot{margin-top:18px;text-align:center;font-size:11px;color:#647086}
</style>
</head>
<body>
<div class="card">
  <div class="logo" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 5.5h16v13H4z"/><path d="M7.5 10l2.5 2-2.5 2M12.5 14h4"/></svg></div>
  <h1>Console</h1>
  <p class="sub">Sign in to manage your live connections</p>
  {{if .Error}}<div class="err">{{.Error}}</div>{{end}}
  <form method="POST" action="/login">
    <label for="username">Username</label>
    <input id="username" name="username" type="text" autocomplete="username" value="{{.User}}" autofocus required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>
  <div class="foot">Private session · encrypted transport</div>
</div>
</body>
</html>`
