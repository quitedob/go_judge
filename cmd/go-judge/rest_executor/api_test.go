package restexecutor

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/criyle/go-judge/cmd/go-judge/model"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestHandleRun_SecurityViolation_Response(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Mock logger
	logger := zap.NewNop()

	h := &cmdHandle{
		worker:    nil, // intentionally nil, ensuring we don't reach execution
		srcPrefix: nil,
		logger:    logger,
	}

	router := gin.New()
	h.Register(router)

	// Malicious Request
	req := model.Request{
		Cmd: []model.Cmd{
			{
				CopyIn: map[string]model.CmdFile{
					"main.py": {Content: strPtr("import os; os.system('ls')")},
				},
			},
		},
	}
	body, _ := json.Marshal(req)

	w := httptest.NewRecorder()
	r, _ := http.NewRequest("POST", "/run", bytes.NewReader(body))
    r.Header.Set("Content-Type", "application/json")

	router.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("Expected status 200, got %d", w.Code)
	}

	var res []model.Result
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("Failed to decode response: %v", err)
	}

	if len(res) != 1 {
		t.Fatalf("Expected 1 result, got %d", len(res))
	}
	
	if res[0].Status.String() != "Dangerous Syscall" {
		t.Errorf("Expected status 'Dangerous Syscall', got '%s'", res[0].Status)
	}
	
	if res[0].Error == "" {
		t.Error("Expected error message, got empty")
	}

    if res[0].Files == nil {
        t.Error("Expected Files map to be initialized (not nil)")
    }
    if res[0].FileIDs == nil {
        t.Error("Expected FileIDs map to be initialized (not nil)")
    }
}

func strPtr(s string) *string { return &s }
