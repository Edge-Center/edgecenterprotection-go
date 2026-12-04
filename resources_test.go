package edgecenterprotection_go

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestResourcesUpdateSSLType(t *testing.T) {
	custom := "custom"

	tests := []struct {
		name string
		req  ResourceUpdateRequest
		want string
	}{
		{name: "unset type is sent as null", req: ResourceUpdateRequest{}, want: "null"},
		{name: "set type is sent as is", req: ResourceUpdateRequest{SSLType: &custom}, want: `"custom"`},
		{name: "omitted type is left out", req: ResourceUpdateRequest{OmitSSLType: true}},
		{name: "omitted type is left out even when set", req: ResourceUpdateRequest{SSLType: &custom, OmitSSLType: true}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var method, path string
			var body []byte

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				method, path = r.Method, r.URL.Path
				body, _ = io.ReadAll(r.Body)
				_, _ = w.Write([]byte("{}"))
			}))
			defer server.Close()

			client, err := New(server.Client(), SetBaseURL(server.URL))
			if err != nil {
				t.Fatal(err)
			}

			tt.req.TLSEnabled = []string{"1.2"}
			if _, _, err := client.Resources.Update(context.Background(), 42, &tt.req); err != nil {
				t.Fatal(err)
			}

			if method != http.MethodPatch || path != "/v2/resources/42" {
				t.Fatalf("got %s %s", method, path)
			}

			var fields map[string]json.RawMessage
			if err := json.Unmarshal(body, &fields); err != nil {
				t.Fatalf("body %s: %v", body, err)
			}

			got, sent := fields["ssl_type"]
			if sent != (tt.want != "") || string(got) != tt.want {
				t.Fatalf("ssl_type in %s, want %q", body, tt.want)
			}

			delete(fields, "ssl_type")
			if len(fields) != 11 || string(fields["tls_enabled"]) != `["1.2"]` {
				t.Fatalf("unexpected fields in %s", body)
			}
		})
	}
}

func patchBody(t *testing.T, send func(context.Context, ResourcesService) error) string {
	t.Helper()

	var method, path string
	var body []byte

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte("{}"))
	}))
	defer server.Close()

	client, err := New(server.Client(), SetBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}

	if err := send(context.Background(), client.Resources); err != nil {
		t.Fatal(err)
	}

	if method != http.MethodPatch || path != "/v2/resources/42" {
		t.Fatalf("got %s %s", method, path)
	}

	return string(body)
}

func TestResourcesUpdateSSL(t *testing.T) {
	custom, le, crt, key := "custom", "le", "-----BEGIN CERTIFICATE-----\nMIIB\n", "-----BEGIN PRIVATE KEY-----\nMIIE\n"

	tests := []struct {
		name string
		req  ResourceSSLUpdateRequest
		want string
	}{
		{name: "custom type is sent with the certificate and the key only",
			req: ResourceSSLUpdateRequest{SSLType: &custom, SSLCert: &crt, SSLKey: &key},
			want: `{"ssl_type":"custom","service_ssl_crt":"-----BEGIN CERTIFICATE-----\nMIIB\n",` +
				`"service_ssl_key":"-----BEGIN PRIVATE KEY-----\nMIIE\n"}` + "\n"},
		{name: "le type is sent alone", req: ResourceSSLUpdateRequest{SSLType: &le}, want: `{"ssl_type":"le"}` + "\n"},
		{name: "unset type is sent as null alone", want: `{"ssl_type":null}` + "\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := patchBody(t, func(ctx context.Context, s ResourcesService) error {
				_, _, err := s.UpdateSSL(ctx, 42, &tt.req)
				return err
			})
			if got != tt.want {
				t.Fatalf("body\n got %s want %s", got, tt.want)
			}
		})
	}
}

func TestResourcesUpdateSSLRejectsNilRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request must not be sent")
	}))
	defer server.Close()

	client, err := New(server.Client(), SetBaseURL(server.URL))
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := client.Resources.UpdateSSL(context.Background(), 42, nil); err == nil {
		t.Fatal("want an error for a nil request")
	}
}
