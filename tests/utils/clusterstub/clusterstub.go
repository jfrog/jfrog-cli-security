// Package clusterstub is a stub Kubernetes API server for the cluster scan tests: a cluster without nodes or pods that serves
// just the resources the scanner reads, with a few TLS certificates in them, so a scan finds cryptographic assets.
package clusterstub

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ContextName is the kubeconfig context of the stub cluster, and the cluster name in the scan results is derived from it.
const ContextName = "e2e-stub"

type resource struct {
	group, version, name, kind string
	namespaced                 bool
	items                      []item
}

// item is one object with the fields the stub filters on.
type item struct {
	namespace, name string
	body            map[string]any
}

func (r resource) groupVersion() string {
	if r.group == "" {
		return r.version
	}
	return r.group + "/" + r.version
}

// Server is the stub API server.
type Server struct {
	srv       *httptest.Server
	resources []resource
}

// New starts a stub cluster with a few namespaces, an Ingress and two TLS secrets (RSA 2048 and ECDSA P-256 certificates).
func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{}
	s.srv = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.srv.Close)

	s.add(resource{version: "v1", name: "namespaces", kind: "Namespace", items: []item{
		object("v1", "Namespace", "", "kube-system", map[string]any{}, "11111111-2222-3333-4444-555555555555"),
		object("v1", "Namespace", "", "app", map[string]any{}, "66666666-7777-8888-9999-000000000000"),
	}})
	s.add(resource{version: "v1", name: "secrets", kind: "Secret", namespaced: true, items: []item{
		object("v1", "Secret", "app", "web-tls", map[string]any{"type": "kubernetes.io/tls", "data": map[string]any{"tls.crt": b64(certificate(t, "web.example.com", false))}}, ""),
		object("v1", "Secret", "app", "api-tls", map[string]any{"type": "kubernetes.io/tls", "data": map[string]any{"tls.crt": b64(certificate(t, "api.example.com", true))}}, ""),
	}})
	s.add(resource{group: "networking.k8s.io", version: "v1", name: "ingresses", kind: "Ingress", namespaced: true, items: []item{
		object("networking.k8s.io/v1", "Ingress", "app", "web", map[string]any{"spec": map[string]any{"tls": []any{map[string]any{"hosts": []any{"web.example.com"}, "secretName": "web-tls"}}}}, ""),
	}})
	return s
}

// URL is the address of the API server.
func (s *Server) URL() string { return s.srv.URL }

// Kubeconfig writes a kubeconfig that points at the stub, with ContextName as its current context, and returns its path.
func (s *Server) Kubeconfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kubeconfig")
	content := fmt.Sprintf(`apiVersion: v1
kind: Config
current-context: %[1]s
clusters:
- name: %[1]s
  cluster:
    server: %[2]s
contexts:
- name: %[1]s
  context:
    cluster: %[1]s
    user: %[1]s
users:
- name: %[1]s
  user:
    token: stub-token
`, ContextName, s.URL())
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func (s *Server) add(r resource) { s.resources = append(s.resources, r) }

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		status(w, http.StatusMethodNotAllowed)
		return
	}
	p := strings.Trim(r.URL.Path, "/")
	switch {
	case p == "version":
		writeJSON(w, map[string]string{"major": "1", "minor": "30", "gitVersion": "v1.30.0-stub", "platform": "linux/amd64"})
	case p == "api":
		writeJSON(w, map[string]any{"kind": "APIVersions", "apiVersion": "v1", "versions": []string{"v1"}})
	case p == "apis":
		s.groups(w)
	case strings.HasPrefix(p, "api/"):
		s.serve(w, "", strings.Split(strings.TrimPrefix(p, "api/"), "/"))
	case strings.HasPrefix(p, "apis/"):
		parts := strings.Split(strings.TrimPrefix(p, "apis/"), "/")
		if len(parts) < 2 {
			status(w, http.StatusNotFound)
			return
		}
		s.serve(w, parts[0], parts[1:])
	default:
		status(w, http.StatusNotFound)
	}
}

func (s *Server) groups(w http.ResponseWriter) {
	seen := map[string]bool{}
	var groups []any
	for _, r := range s.resources {
		if r.group == "" || seen[r.group] {
			continue
		}
		seen[r.group] = true
		gv := map[string]string{"groupVersion": r.groupVersion(), "version": r.version}
		groups = append(groups, map[string]any{"name": r.group, "versions": []any{gv}, "preferredVersion": gv})
	}
	writeJSON(w, map[string]any{"kind": "APIGroupList", "apiVersion": "v1", "groups": groups})
}

// serve answers <version>, <version>/<resource> and <version>/namespaces/<ns>/<resource>[/<name>] for one group.
func (s *Server) serve(w http.ResponseWriter, group string, parts []string) {
	version, rest := parts[0], parts[1:]
	if len(rest) == 0 {
		s.discovery(w, group, version)
		return
	}
	ns := ""
	if rest[0] == "namespaces" && len(rest) >= 3 {
		ns, rest = rest[1], rest[2:]
	}
	var found *resource
	for i := range s.resources {
		if r := &s.resources[i]; r.group == group && r.version == version && r.name == rest[0] {
			found = r
		}
	}
	if found == nil {
		status(w, http.StatusNotFound)
		return
	}
	var items []any
	for _, it := range found.items {
		if ns != "" && it.namespace != ns {
			continue
		}
		if len(rest) == 2 {
			if it.name == rest[1] {
				writeJSON(w, it.body)
				return
			}
			continue
		}
		items = append(items, it.body)
	}
	if len(rest) == 2 {
		status(w, http.StatusNotFound)
		return
	}
	if items == nil {
		items = []any{}
	}
	writeJSON(w, map[string]any{"apiVersion": found.groupVersion(), "kind": found.kind + "List", "metadata": map[string]any{"resourceVersion": "1"}, "items": items})
}

func (s *Server) discovery(w http.ResponseWriter, group, version string) {
	var list []any
	var gv string
	for _, r := range s.resources {
		if r.group == group && r.version == version {
			gv = r.groupVersion()
			list = append(list, map[string]any{"name": r.name, "kind": r.kind, "namespaced": r.namespaced, "verbs": []string{"get", "list"}})
		}
	}
	if list == nil {
		status(w, http.StatusNotFound)
		return
	}
	writeJSON(w, map[string]any{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": gv, "resources": list})
}

func object(apiVersion, kind, namespace, objName string, extra map[string]any, uid string) item {
	meta := map[string]any{"name": objName}
	if namespace != "" {
		meta["namespace"] = namespace
	}
	if uid != "" {
		meta["uid"] = uid
	}
	o := map[string]any{"apiVersion": apiVersion, "kind": kind, "metadata": meta}
	for k, v := range extra {
		o[k] = v
	}
	return item{namespace: namespace, name: objName, body: o}
}

// certificate returns a self-signed PEM certificate for host, with an ECDSA P-256 key or an RSA 2048 key.
func certificate(t *testing.T, host string, ecdsaKey bool) []byte {
	t.Helper()
	var key any
	var pub any
	if ecdsaKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		key, pub = k, &k.PublicKey
	} else {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		key, pub = k, &k.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func status(w http.ResponseWriter, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	body := fmt.Sprintf(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":%d,"reason":%q,"message":%q}`, code, http.StatusText(code), http.StatusText(code))
	_, _ = w.Write([]byte(body))
}
