package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSelectedExit(t *testing.T) {
	for _, tt := range []struct{ body, want string }{
		{`{"proxies":{"exit-auto":{"now":"link-nl"}}}`, "nl"},
		{`{"proxies":{"exit-auto":{"now":"fallback"},"fallback":{"now":"link-fr"}}}`, "fr"},
		{`{"proxies":{"exit-auto":{"now":"exit-auto"}}}`, ""},
		{`not JSON`, ""},
	} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tt.body) }))
		got := selectedExit(s.URL)
		s.Close()

		if got != tt.want {
			t.Errorf("got %q want %q", got, tt.want)
		}
	}
}
