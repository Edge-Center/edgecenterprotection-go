package edgecenterprotection_go

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOriginsZeroMaxFailsAndEmptyComment(t *testing.T) {
	tests := []struct {
		name         string
		req          OriginCreateRequest
		wantMaxFails string
		wantComment  string
	}{
		{name: "zero values are left out by default", req: OriginCreateRequest{}},
		{name: "set values are sent as is", req: OriginCreateRequest{MaxFails: 3, Comment: "backup"}, wantMaxFails: "3", wantComment: `"backup"`},
		{name: "requested zero max fails is sent", req: OriginCreateRequest{SendMaxFails: true}, wantMaxFails: "0"},
		{name: "requested empty comment is sent", req: OriginCreateRequest{SendComment: true}, wantComment: `""`},
		{name: "requested fields keep their values", req: OriginCreateRequest{MaxFails: 7, Comment: "x", SendMaxFails: true, SendComment: true}, wantMaxFails: "7", wantComment: `"x"`},
	}

	calls := []struct {
		method string
		path   string
		call   func(*Client, *OriginCreateRequest) error
	}{
		{method: http.MethodPost, path: "/v2/resources/42/origins", call: func(c *Client, r *OriginCreateRequest) error {
			_, _, err := c.Origins.Create(context.Background(), 42, r)
			return err
		}},
		{method: http.MethodPatch, path: "/v2/resources/42/origins/7", call: func(c *Client, r *OriginCreateRequest) error {
			_, _, err := c.Origins.Update(context.Background(), 42, 7, r)
			return err
		}},
	}

	for _, call := range calls {
		for _, tt := range tests {
			t.Run(call.method+" "+tt.name, func(t *testing.T) {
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

				req := tt.req
				req.IP = "203.0.113.10"
				req.Mode = "backup"
				if err := call.call(client, &req); err != nil {
					t.Fatal(err)
				}

				if method != call.method || path != call.path {
					t.Fatalf("got %s %s", method, path)
				}

				var fields map[string]json.RawMessage
				if err := json.Unmarshal(body, &fields); err != nil {
					t.Fatalf("body %s: %v", body, err)
				}

				for key, want := range map[string]string{"origin_max_fails": tt.wantMaxFails, "origin_comment": tt.wantComment} {
					got, sent := fields[key]
					if sent != (want != "") || string(got) != want {
						t.Fatalf("%s in %s, want %q", key, body, want)
					}
					delete(fields, key)
				}

				if len(fields) != 2 || string(fields["origin_data"]) != `"203.0.113.10"` || string(fields["origin_mode"]) != `"backup"` {
					t.Fatalf("unexpected fields in %s", body)
				}
			})
		}
	}
}
