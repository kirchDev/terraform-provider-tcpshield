package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kirchDev/terraform-provider-tcpshield/internal/client"
)

func TestDomainCheckDoesNotHidePermissionFailures(t *testing.T) {
	for _, msg := range []string{"Failed to verify domain.", "Permission denied", "Invalid API key"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": msg})
		}))
		d := dataSourceBase{client: client.New(srv.URL, "test", "test")}
		ok, response, err := checkCall(t.Context(), &d, http.MethodPost, "/networks/1/domains/preverify", body{"domain_name": "example.org"})
		srv.Close()
		if ok || (err == nil) != (msg == "Failed to verify domain.") || (err != nil) != response.IsNull() {
			t.Errorf("%q: got %v, %v, %v", msg, ok, response, err)
		}
	}
}
