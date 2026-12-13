package controller

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/gin-gonic/gin"
)

func newTestEngine(tokens map[string]string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	e := gin.New()
	e.Use(gin.Recovery())
	NewOpController(tokens).Register(e)
	return e
}

func TestHandleLogin(t *testing.T) {
	e := newTestEngine(map[string]string{"alice": "tok-123"})

	cases := []struct {
		name       string
		body       string
		wantCode   int
		wantReject bool
		wantUnch   bool
	}{
		{
			name:     "valid token",
			body:     `{"op":"Login","content":{"user":"alice","metas":{"token":"tok-123"}}}`,
			wantCode: http.StatusOK,
			wantUnch: true,
		},
		{
			name:       "wrong token",
			body:       `{"op":"Login","content":{"user":"alice","metas":{"token":"tok-999"}}}`,
			wantCode:   http.StatusOK,
			wantReject: true,
		},
		{
			name:       "unknown user",
			body:       `{"op":"Login","content":{"user":"eve","metas":{"token":"tok-123"}}}`,
			wantCode:   http.StatusOK,
			wantReject: true,
		},
		{
			name:       "empty token",
			body:       `{"op":"Login","content":{"user":"alice","metas":{"token":""}}}`,
			wantCode:   http.StatusOK,
			wantReject: true,
		},
		{
			name:     "malformed json returns single 400 JSON",
			body:     `{not-json`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/handler", bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if tc.wantCode == http.StatusBadRequest {
				var errResp Response
				if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
					t.Fatalf("expected single valid JSON 400 body, got %q: %v", rec.Body.String(), err)
				}
				return
			}
			var res plugin.Response
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if res.Reject != tc.wantReject || res.Unchange != tc.wantUnch {
				t.Fatalf("unexpected response %+v", res)
			}
		})
	}
}
