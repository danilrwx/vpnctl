// Package agent is the narrow privileged executor on a host: it takes a signed
// tree, checks it and installs it. No shell, no arbitrary paths, no self-started
// work — only the request it was given.
package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/danilrwx/vpnctl-go/internal/hostscript"
	"github.com/danilrwx/vpnctl-go/internal/plan"
	"github.com/danilrwx/vpnctl-go/internal/state"
)

// Version is the protocol version this binary speaks.
const Version = 1

// AllowedPrefixes are the only places the agent writes. It runs as root, so the
// list is the difference between "one narrow thing" and "another sshd".
var AllowedPrefixes = []string{"/etc/", "/var/www/sub/"}

// AllowedModes are the only file modes a request may ask for.
var AllowedModes = []int{0o600, 0o644}

// ClockSkew is how old a signed request may be.
const ClockSkew = 5 * time.Minute

// File is one file of the tree.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Mode   int    `json:"mode"`
	Body   string `json:"body"` // base64
}

// Request is what the client sends.
type Request struct {
	V        int      `json:"v"`
	Op       string   `json:"op"` // plan or apply
	Host     string   `json:"host"`
	Commit   string   `json:"commit"`
	TreeHash string   `json:"tree_hash"`
	TS       int64    `json:"ts"`
	Nonce    string   `json:"nonce"`
	Files    []File   `json:"files,omitempty"`
	Paths    []string `json:"paths,omitempty"` // plan only
	Sig      string   `json:"sig"`
}

// Response is what the host answers.
type Response struct {
	SelectedExit string            `json:"selected_exit,omitempty"`
	V            int               `json:"v"`
	OK           bool              `json:"ok"`
	Code         string            `json:"code,omitempty"`
	Error        string            `json:"error,omitempty"`
	Marker       string            `json:"marker,omitempty"`
	Bootstrapped bool              `json:"bootstrapped,omitempty"`
	Hashes       map[string]string `json:"hashes,omitempty"`
	// Bodies is the content of the files a read op asked for, base64.
	Bodies map[string]string `json:"bodies,omitempty"`
	// Samples are the metrics lines the host collected, newest last.
	Samples []string `json:"samples,omitempty"`
	// Certs are the certificates the host holds.
	Certs      []CertInfo    `json:"certs,omitempty"`
	Changes    []Change      `json:"changes,omitempty"`
	Probe      string        `json:"probe,omitempty"`
	Matrix     []ProbeResult `json:"matrix,omitempty"`
	RolledBack bool          `json:"rolled_back,omitempty"`
	Log        []string      `json:"log,omitempty"`
}

// Change is one path the apply touched.
type Change struct {
	Path   string `json:"path"`
	Status string `json:"status"`
}

// Message is the exact string a request signs: v|op|host|commit|tree_hash|ts|nonce.
func Message(r *Request) string {
	return fmt.Sprintf("%d|%s|%s|%s|%s|%d|%s",
		r.V, r.Op, r.Host, r.Commit, r.TreeHash, r.TS, r.Nonce)
}

// TreeHash is the digest of the file list: path\0sha256\0mode per line, sorted.
func TreeHash(files []File) string {
	lines := make([]string, 0, len(files))
	for _, f := range files {
		lines = append(lines, fmt.Sprintf("%s\x00%s\x00%d", f.Path, f.SHA256, f.Mode))
	}

	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))

	return hex.EncodeToString(sum[:])
}

// Verify checks everything that can be checked before touching the host.
func Verify(r *Request, host string, pub *ecdsa.PublicKey, now time.Time) error {
	if r.V != Version {
		return &Error{Code: "version", Err: fmt.Errorf("protocol %d, this agent speaks %d", r.V, Version)}
	}

	if r.Host != host {
		return &Error{Code: "host", Err: fmt.Errorf("the request is for %q, this host is %q", r.Host, host)}
	}

	skew := now.Sub(time.Unix(r.TS, 0))
	if skew < -ClockSkew || skew > ClockSkew {
		return &Error{Code: "stale", Err: fmt.Errorf("request is %s old", skew.Round(time.Second))}
	}

	if r.Nonce == "" {
		return &Error{Code: "replay", Err: errors.New("no nonce")}
	}

	if got := TreeHash(r.Files); got != r.TreeHash {
		return &Error{Code: "tree", Err: fmt.Errorf("tree hash %s, files give %s", r.TreeHash, got)}
	}

	if err := verifySig(Message(r), r.Sig, pub); err != nil {
		return &Error{Code: "signature", Err: err}
	}

	for _, f := range r.Files {
		if err := CheckPath(f.Path, f.Mode); err != nil {
			return err
		}

		body, err := base64.StdEncoding.DecodeString(f.Body)
		if err != nil {
			return &Error{Code: "tree", Err: fmt.Errorf("%s: body: %w", f.Path, err)}
		}

		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return &Error{Code: "tree", Err: fmt.Errorf("%s: content does not match its hash", f.Path)}
		}
	}

	return nil
}

// CheckPath is the whitelist: absolute, inside the allowed prefixes, no
// traversal, an allowed mode and no symlink in the chain.
func CheckPath(path string, mode int) error {
	if !filepath.IsAbs(path) {
		return &Error{Code: "path", Err: fmt.Errorf("%s: not an absolute path", path)}
	}

	if strings.Contains(path, "..") {
		return &Error{Code: "path", Err: fmt.Errorf("%s: contains a parent directory reference", path)}
	}

	if strings.ContainsFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return &Error{Code: "path", Err: fmt.Errorf("%q: control character", path)}
	}

	ok := false

	for _, p := range AllowedPrefixes {
		if strings.HasPrefix(path, p) {
			ok = true
			break
		}
	}

	if !ok {
		return &Error{Code: "path", Err: fmt.Errorf("%s: outside %s", path, strings.Join(AllowedPrefixes, ", "))}
	}

	allowed := false

	for _, m := range AllowedModes {
		if mode == m {
			allowed = true
		}
	}

	if !allowed {
		return &Error{Code: "path", Err: fmt.Errorf("%s: mode %o is not allowed", path, mode)}
	}
	// a symlink anywhere in the chain would redirect the write
	for p := path; p != "/" && p != "."; p = filepath.Dir(p) {
		if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return &Error{Code: "path", Err: fmt.Errorf("%s: %s is a symlink", path, p)}
		}
	}

	return nil
}

// Error carries the machine-readable code the client decides on.
type Error struct {
	Code string
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// ParsePublicKey reads an ECDSA P-256 public key, PEM-wrapped or raw DER.
func ParsePublicKey(data []byte) (*ecdsa.PublicKey, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}

	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		if cert, cerr := x509.ParseCertificate(der); cerr == nil {
			key = cert.PublicKey
		} else {
			return nil, err
		}
	}

	pub, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an ECDSA key")
	}

	return pub, nil
}

func verifySig(msg, sigB64 string, pub *ecdsa.PublicKey) error {
	raw, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}

	sum := sha256.Sum256([]byte(msg))
	if !ecdsa.VerifyASN1(pub, sum[:], raw) {
		return errors.New("signature does not match")
	}

	return nil
}

// Sign produces the signature of a request with the operator's key.
func Sign(r *Request, key *ecdsa.PrivateKey) (string, error) {
	sum := sha256.Sum256([]byte(Message(r)))

	sig, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(sig), nil
}

// Plan hashes the requested paths on the host and reports the marker.
func Plan(r *Request, markerPath, bootstrapPath string) Response {
	res := Response{V: Version, OK: true, Hashes: map[string]string{}}
	if m, err := os.ReadFile(markerPath); err == nil {
		res.Marker = strings.TrimSpace(string(m))
	}

	if _, err := os.Stat(bootstrapPath); err == nil {
		res.Bootstrapped = true
	}

	for _, p := range r.Paths {
		if _, err := os.Lstat(p); err != nil {
			res.Hashes[p] = ""
			continue
		}

		if sum, err := hashFile(p); err == nil {
			res.Hashes[p] = sum
		}
	}

	if res.Hashes["/etc/sing-box/config.json"] != "" && res.Hashes["/etc/vpnctl/probe.json"] != "" {
		res.SelectedExit = selectedExit(proxiesURL)
	}

	return res
}

// Apply stages the files, checks them, swaps them in and probes. On a failed
// check or probe it restores the backup and says so.
func Apply(r *Request, root string, out func(string)) Response {
	res := Response{V: Version, OK: true}
	// the engine and the role follow from the tree itself, no extra fields to sign
	engine, role := "sing-box", "exit"

	for _, f := range r.Files {
		if strings.HasPrefix(f.Path, "/etc/xray/") {
			engine = "xray"
		}

		if f.Path == "/etc/caddy/Caddyfile" {
			role = "entry"
		}
	}

	stage := filepath.Join(root, ".vpnctl")
	if err := os.RemoveAll(stage); err != nil {
		return fail(res, "io", err)
	}

	hp := plan.HostPlan{Name: r.Host}
	for _, f := range r.Files {
		body, err := base64.StdEncoding.DecodeString(f.Body)
		if err != nil {
			return fail(res, "tree", err)
		}

		dst := filepath.Join(stage, strings.TrimPrefix(f.Path, "/"))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fail(res, "io", err)
		}

		if err := os.WriteFile(dst, body, os.FileMode(f.Mode)); err != nil {
			return fail(res, "io", err)
		}

		status := plan.Changed
		if cur, err := hashFile(f.Path); err != nil {
			status = plan.New
		} else if cur == f.SHA256 {
			status = plan.Unchanged
		}

		hp.Files = append(hp.Files, plan.FileStatus{Path: f.Path, Status: status})
		res.Changes = append(res.Changes, Change{Path: f.Path, Status: status.Mark()})
	}
	// checks before the swap: a broken config never reaches /etc
	for _, f := range hp.Files {
		if f.Status == plan.Unchanged {
			continue
		}

		cmd, ok := hostscript.CheckCmd(engine, f.Path)
		if !ok {
			continue
		}

		if err := runSh(cmd); err != nil {
			out("check failed: " + f.Path)
			return fail(res, "check", err)
		}

		out("check ok: " + f.Path)
	}

	backup := filepath.Join(root, "backup", r.Commit)
	if err := runSh(hostscript.InstallScript(hp, backup)); err != nil {
		out("swap failed, rolling back")

		_ = runSh(hostscript.RollbackScript(hp, backup))
		res.RolledBack = true

		return fail(res, "io", err)
	}

	out("swapped")

	probe := hostscript.ProbeScript(roleOf(role))

	code, err := outputSh(probe)
	if err != nil || strings.TrimSpace(code) != "204" {
		out("probe failed: " + strings.TrimSpace(code))

		_ = runSh(hostscript.RollbackScript(hp, backup))
		res.RolledBack = true
		r2 := fail(res, "probe", fmt.Errorf("probe returned %q", strings.TrimSpace(code)))

		return r2
	}

	res.Probe = "204"

	return res
}

// Mark writes the files it is given and touches nothing else: it is how a host
// with no changes records the commit it runs and the hashes it already has. A
// device that reaches the hosts only through the agent has no shell, so this is
// the only way it can move the marker at all.
func Mark(r *Request) Response {
	res := Response{V: Version, OK: true}

	for _, f := range r.Files {
		if err := CheckPath(f.Path, f.Mode); err != nil {
			return fail(res, "path", err)
		}

		body, err := base64.StdEncoding.DecodeString(f.Body)
		if err != nil {
			return fail(res, "tree", err)
		}

		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return fail(res, "tree", fmt.Errorf("%s: content does not match its hash", f.Path))
		}

		if err := writeAtomic(f.Path, body, os.FileMode(f.Mode)); err != nil {
			return fail(res, "io", err)
		}

		res.Changes = append(res.Changes, Change{Path: f.Path, Status: plan.Changed.Mark()})
	}

	return res
}

// writeAtomic writes beside the target and renames: a reader never sees half a
// file, and a failure leaves the previous one in place.
func writeAtomic(path string, body []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	f, err := os.CreateTemp(filepath.Dir(path), ".vpnctl-*")
	if err != nil {
		return err
	}

	tmp := f.Name()

	defer func() { _ = os.Remove(tmp) }()

	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		return err
	}

	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}

	if err := f.Close(); err != nil {
		return err
	}

	return os.Rename(tmp, path)
}

func roleOf(role string) state.Role {
	if role == "entry" {
		return state.Entry
	}

	return state.Exit
}

func fail(res Response, code string, err error) Response {
	res.OK = false
	res.Code = code
	res.Error = err.Error()

	return res
}

func hashFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}

	sum := sha256.Sum256(b)

	return hex.EncodeToString(sum[:]), nil
}

// The shell is a seam: a test replaces these with a recorder and asks what the
// agent would have run, without root and without a host. Production never
// changes them.
var (
	runSh    = func(script string) error { return exec.Command("sh", "-c", script).Run() }
	outputSh = func(script string) (string, error) {
		b, err := exec.Command("sh", "-c", script).Output()
		return string(b), err
	}
)

func newKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func nowUnix() int64 { return time.Now().Unix() }

// newNonce is 16 random bytes in hex.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}

	return hex.EncodeToString(b)
}

func sumOf(body string) (string, error) {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:]), nil
}

func encodeBody(body string) string { return base64.StdEncoding.EncodeToString([]byte(body)) }

// MaxRead caps one file a read may return: the op exists for drift diffs, and a
// multi-megabyte answer over the agent's stdin is a way to hurt the host.
const MaxRead = 1 << 20

// Read returns the content of files the agent itself applied. The manifest is
// the allow list on purpose: a signed request cannot be trusted with arbitrary
// paths, and the paths a diff needs are exactly the ones in the manifest.
func Read(r *Request, manifestPath string) Response {
	res := Response{V: Version, OK: true, Bodies: map[string]string{}}

	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fail(res, "manifest", err)
	}

	known := map[string]bool{}

	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			known[fields[1]] = true
		}
	}

	for _, path := range r.Paths {
		// the manifest is the allow list; the common path checks stay, so a
		// manifest cannot name something outside the agent's world
		if err := CheckPath(path, 0o644); err != nil {
			return fail(res, "path", err)
		}

		if !known[path] {
			return fail(res, "path", fmt.Errorf("%s: not in %s", path, filepath.Base(manifestPath)))
		}

		body, err := os.ReadFile(path)
		if err != nil {
			return fail(res, "io", err)
		}

		if len(body) > MaxRead {
			return fail(res, "size", fmt.Errorf("%s: larger than %d bytes", path, MaxRead))
		}

		res.Bodies[path] = base64.StdEncoding.EncodeToString(body)
	}

	return res
}

// MetricsDir is where the host timer writes one JSON line every five minutes.
const MetricsDir = "/var/lib/vpnctl/metrics"

// MaxSamples caps one metrics answer: a month of five-minute samples is under
// ten thousand lines, and the screen shows the newest handful.
const MaxSamples = 500

// ReadMetrics returns the newest sample lines the host collected. The files are
// the host's own log, not a rendered one, so they are not in applied.sha256 and
// the read op cannot serve them.
func ReadMetrics(dir string, last int) Response {
	res := Response{V: Version, OK: true}

	if last <= 0 || last > MaxSamples {
		last = 288
	}

	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return fail(res, "metrics", err)
	}

	sort.Strings(files)

	var lines []string

	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			return fail(res, "metrics", err)
		}

		if len(body) > 4<<20 {
			body = body[len(body)-(4<<20):]
		}

		lines = append(lines, strings.Split(strings.TrimSpace(string(body)), "\n")...)
	}

	if len(lines) > last {
		lines = lines[len(lines)-last:]
	}

	res.Samples = make([]string, 0, len(lines))

	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			res.Samples = append(res.Samples, line)
		}
	}

	return res
}

// CaddyCerts is where Caddy keeps the certificates it obtained. The path follows
// HOME=/var/lib/caddy of its unit, not the repository: nothing about it is
// rendered, so the read op cannot serve it either.
const CaddyCerts = "/var/lib/caddy/.local/share/caddy/certificates"

// CertInfo is one certificate a host holds, as the phone shows it.
type CertInfo struct {
	Name     string   `json:"name"`
	NotAfter int64    `json:"not_after"`
	Names    []string `json:"names,omitempty"`
}

// ReadCerts returns the certificates under root: the name Caddy filed them
// under, the expiry and the names they cover. A host without Caddy answers
// with an empty list, not an error.
func ReadCerts(root string) Response {
	res := Response{V: Version, OK: true, Certs: []CertInfo{}}

	if _, err := os.Stat(root); err != nil {
		return res
	}

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		if d.IsDir() || !strings.HasSuffix(path, ".crt") {
			return nil
		}

		// one unreadable or foreign file must not hide the certificates that
		// are fine, so a file that does not parse is skipped, not fatal
		if info, ok := certOf(path); ok {
			res.Certs = append(res.Certs, info)
		}

		if len(res.Certs) >= 50 {
			return filepath.SkipAll
		}

		return nil
	})
	if err != nil {
		return fail(res, "cert", err)
	}

	sort.Slice(res.Certs, func(i, j int) bool { return res.Certs[i].Name < res.Certs[j].Name })

	return res
}

// certOf parses one PEM certificate; ok=false means "not a certificate we can
// read", never "the host is broken".
func certOf(path string) (CertInfo, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return CertInfo{}, false
	}

	block, _ := pem.Decode(body)
	if block == nil {
		return CertInfo{}, false
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertInfo{}, false
	}

	return CertInfo{
		Name:     strings.TrimSuffix(filepath.Base(path), ".crt"),
		NotAfter: cert.NotAfter.Unix(),
		Names:    cert.DNSNames,
	}, true
}
