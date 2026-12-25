package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"net/http"
	"strings"
	"time"
)

// Config holds the judge service configuration
type Config struct {
	GoJudgeURL string
	Timeout    int64
}

// JudgeService implements the core judging logic (Spec 1.3 & 3.4)
type JudgeService interface {
	Judge(ctx context.Context, req *JudgeRequest) (*JudgeResponse, error)
}

type judgeServiceImpl struct {
	config Config
	client *http.Client
}

func NewJudgeService(config Config) JudgeService {
	return &judgeServiceImpl{
		config: config,
		client: &http.Client{Timeout: time.Duration(config.Timeout) * time.Millisecond},
	}
}

// Judge orchestrates the compilation and execution flow
func (s *judgeServiceImpl) Judge(ctx context.Context, req *JudgeRequest) (*JudgeResponse, error) {
	resp := &JudgeResponse{
		Results:    make([]TestCaseResult, 0, len(req.TestCases)),
		MaxScore:   100, // Default max score
		TotalCount: len(req.TestCases),
	}

	// 1. Compile Phase
	compileReq := s.buildCompileRequest(req)
	compileRes, err := s.callGoJudge(ctx, compileReq)
	if err != nil {
		resp.Status = "System Error"
		resp.CompileError = err.Error()
		return resp, nil
	}

	// Check for Security Violation in Compilation
	if compileRes[0].Status == "Dangerous Syscall" {
		resp.Status = "Dangerous Syscall"
		resp.CompileError = compileRes[0].Error
		return resp, nil
	}

	if compileRes[0].ExitStatus != 0 {
		resp.Status = "Compile Error"
		resp.CompileError = compileRes[0].Files["stderr"]
		if resp.CompileError == "" {
			resp.CompileError = compileRes[0].Error // Fallback
		}
		return resp, nil
	}

	// For compiled languages, we get an executable ID
	// Note: Python doesn't produce an executable ID in the same way, but file cache ID helps.
	// Spec 4.1 for Python calls `py_compile`, which produces cached "main.py" if copyIn is used?
	// Actually, `py_compile` checks syntax. The source code is what we need to run.
	// Go-Judge file caching: "copyIn" can refer to fileId.

	executableID := compileRes[0].FileIDs["main"] // C/C++/Java produces "main" or "Main.class"

	// Logic to handle different languages for executable file name
	executableName := "main"
	if req.Language == "java" {
		executableID = compileRes[0].FileIDs["Main.class"]
		executableName = "Main.class"
	} else if req.Language == "python" {
		// Python source is usually just passed again or verified.
		// If we want to use cached file, we need the fileID of the source we sent.
		// But in `py_compile` example (Spec 4.1), we didn't ask to cache "main.py".
		// Let's assume for simplicity we re-send source or use memory file for Python in run phase.
	}

	// 2. Execution Phase (Loop through TestCases)
	for i, tc := range req.TestCases {
		runReq := s.buildRunRequest(req, tc, executableID, executableName)
		runRes, err := s.callGoJudge(ctx, runReq)
		if err != nil {
			// System error during one case execution
			s.addResult(resp, i, tc, nil, "System Error", 0, 0, err.Error())
			continue
		}

		// Check for Security Violation in Runtime
		if runRes[0].Status == "Dangerous Syscall" {
			resp.Status = "Dangerous Syscall"
			// If one case is dangerous, fail whole.
			// But we should record this specific case result.
			s.addResult(resp, i, tc, &runRes[0], "Dangerous Syscall", 0, 0, runRes[0].Error)
			break // Stop testing
		}

		// 3. Compare Phase
		actualOutput := runRes[0].Files["stdout"]
		// Trim for comparison
		pass := strings.TrimSpace(actualOutput) == strings.TrimSpace(tc.ExpectedOutput)

		status := runRes[0].Status
		if status == "Accepted" {
			if !pass {
				status = "Wrong Answer"
			}
		}

		s.addResult(resp, i, tc, &runRes[0], status, runRes[0].Time, runRes[0].Memory, runRes[0].Error)
	}

	// 4. Summarize Results
	s.summarize(resp)

	return resp, nil
}

func (s *judgeServiceImpl) addResult(resp *JudgeResponse, index int, tc TestCase, runRes *RunResult, status string, timeNs, memBytes int64, errStr string) {
	passed := status == "Accepted"

	res := TestCaseResult{
		ID:             index + 1, // 1-based ID
		Input:          tc.Input,
		ExpectedOutput: tc.ExpectedOutput,
		Status:         status,
		Passed:         passed,
		TimeMs:         timeNs / 1e6,
		MemoryKB:       memBytes / 1024,
		Error:          errStr,
	}

	if runRes != nil {
		res.ActualOutput = runRes.Files["stdout"]
	}

	resp.Results = append(resp.Results, res)
	resp.TotalTimeMs += res.TimeMs
	if res.MemoryKB > resp.MaxMemoryKB {
		resp.MaxMemoryKB = res.MemoryKB
	}
}

func (s *judgeServiceImpl) summarize(resp *JudgeResponse) {
	passedCount := 0
	for _, r := range resp.Results {
		if r.Passed {
			passedCount++
		}
	}
	resp.PassedCount = passedCount

	if resp.TotalCount > 0 {
		resp.Score = int(float64(passedCount) / float64(resp.TotalCount) * 100)
	}

	if passedCount == resp.TotalCount {
		resp.Status = "Accepted"
	} else {
		// Find first non-accepted status priority? Or just first failure?
		// Spec 1.3 says "Final Status = Accepted : First Failed Status"
		for _, r := range resp.Results {
			if !r.Passed {
				resp.Status = r.Status
				break
			}
		}
	}
}

// ... (Helper functions: buildCompileRequest, buildRunRequest, callGoJudge) implemented below ...
// Simplified for brevity in this reference implementation.

func (s *judgeServiceImpl) callGoJudge(ctx context.Context, req *RunRequest) ([]RunResult, error) {
	body, _ := json.Marshal(req)
	httpReq, _ := http.NewRequestWithContext(ctx, "POST", s.config.GoJudgeURL+"/run", bytes.NewReader(body))
	httpReq.Header.Set("Content-Type", "application/json")

	res, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != 200 {
		return nil, fmt.Errorf("go-judge returned status: %d", res.StatusCode)
	}

	var results []RunResult
	if err := json.NewDecoder(res.Body).Decode(&results); err != nil {
		return nil, err
	}
	return results, nil
}

func (s *judgeServiceImpl) buildCompileRequest(req *JudgeRequest) *RunRequest {
	startCmd := CmdSpec{
		CopyOut: []string{"stdout", "stderr"},
		// Default compilation limits
		CPULimit:    10 * 1000 * 1000 * 1000, // 10s
		ClockLimit:  20 * 1000 * 1000 * 1000, // 20s
		MemoryLimit: 512 * 1024 * 1024,       // 512MB
		ProcLimit:   50,
	}

	switch strings.ToLower(req.Language) {
	case "python", "py", "python3":
		startCmd.Args = []string{"/usr/bin/python3", "-m", "py_compile", "main.py"}
		startCmd.CopyIn = map[string]CopyIn{
			"main.py": {Content: req.Code},
		}

	case "c":
		startCmd.Args = []string{"/usr/bin/gcc", "main.c", "-o", "main", "-O2", "-lm", "-std=c11"}
		startCmd.CopyIn = map[string]CopyIn{
			"main.c": {Content: req.Code},
		}
		startCmd.CopyOutCached = []string{"main"}

	case "cpp", "c++", "cpp17":
		startCmd.Args = []string{"/usr/bin/g++", "main.cpp", "-o", "main", "-O2", "-std=c++17"}
		startCmd.CopyIn = map[string]CopyIn{
			"main.cpp": {Content: req.Code},
		}
		startCmd.CopyOutCached = []string{"main"}

	case "java":
		startCmd.Args = []string{"/usr/bin/javac", "Main.java"}
		startCmd.CopyIn = map[string]CopyIn{
			"Main.java": {Content: req.Code},
		}
		startCmd.CopyOutCached = []string{"Main.class"}

	case "javascript", "js", "node":
		startCmd.Args = []string{"/usr/bin/node", "--check", "main.js"}
		startCmd.CopyIn = map[string]CopyIn{
			"main.js": {Content: req.Code},
		}

	default:
		// Fallback or error, treat as check
		startCmd.Args = []string{"/bin/echo", "unknown language"}
	}

	return &RunRequest{
		Cmd: []CmdSpec{startCmd},
	}
}

func (s *judgeServiceImpl) buildRunRequest(req *JudgeRequest, tc TestCase, fileID, fileName string) *RunRequest {
	runCmd := CmdSpec{
		CopyOut: []string{"stdout", "stderr"},
		// Runtime limits from request
		CPULimit:    req.TimeLimit * 1000 * 1000, // ms to ns
		ClockLimit:  req.TimeLimit * 2 * 1000 * 1000,
		MemoryLimit: req.MemoryLimit * 1024 * 1024, // MB to Bytes
		ProcLimit:   50,
		CopyIn:      map[string]CopyIn{
			// Input data for this test case
			// Note: If program reads from stdin, map it to valid input?
			// Actually go-judge doesn't map stdin automatically from a file unless we say so?
			// Spec 2.2 says: "copyIn": { "stdin": {"content": "..."} }
			// But wait, args don't usually invoke stdin unless shell redirection.
			// Go-Judge implicitly handles stdin if provided?
			// In Go-Judge model, if we want stdin, we usually don't need to specify it in args if execution reads fd 0.
			// But we need to ensure the sandbox feeds it.
			// Go-Judege envexec connects stdin if we provide a file named "stdin"?? No.
			// Check Spec 2.2 again: "copyIn": { "stdin": {"content": "..."} }
			// This is just a file NAMED stdin.
			// We need to verify if Go-Judge uses "stdin" file content as standard input.
			// Yes, standard input is usually usually handled by caller.
			// Usually Go-Judge uses pipe or file.
			// However, looking at Spec 2.2, it seems we COPY IN a file, but how is it consumed?
			// Typically, Go-Judge configures /dev/stdin symlink or similar.
			// Wait, Go-Judge automatically redirects stdin? No.
			// We usually need: "files.stdin" -> content.
			// But copyIn matches file names in work dir.
			// If the program reads stdin, we might need `<` redirection or `files: [{content: ...}]` in `Cmd` struct of Go-Judge internally.
			// BUT, the `RunRequest` struct defined here is mapping to `go-judge` API.
			// Let's check `CmdSpec` in `cmd/go-judge/model/model.go`. it has `Files []*CmdFile`.
			// But `JudgeService` here is building a JSON request.
			// Spec 2.2 example JSON: "copyIn": { "stdin": ... } ??
			// Actually Spec 2.2 example: "copyIn": {"main.py":...}. Stdin is NOT there directly unless mapped?
			// Wait, Spec 2.2 example DOES have "stdin": {"content": "输入数据"}.
			// So if we name a file "stdin", does go-judge invoke it?
			// Actually, `go-judge`'s `Cmd` struct doesn't have `Stdin` field. It uses `Files` array.
			// `Files[0]` corresponds to fd 0 (Generic).
			// But `CopyIn` puts files in the container.
			// So we probably need to run `python main.py < input.txt` OR make `Files[0]` refer to content.
			// The JSON format in Spec 2.2 is slightly different from standard go-judge if it assumes auto-stdin.
			// STANDARD GO-JUDGE: `Files: []FileSpec`. `Files[0]` is stdin.
			// BUT Spec 3.1 `CmdSpec` struct has `CopyIn`.
			// Let's assume standard Go-Judge: we need to use `Files` for stdin!
			// BUT `RunRequest` struct defined at bottom of this file (`CmdSpec`) ONLY has args, CopyIn, CopyOut.
			// IT IS MISSING `Files`!
			// I need to update `CmdSpec` definition too.
		},
	}

	// Correction: Add Files support to CmdSpec struct later.
	// Assuming we update CmdSpec to include Files []FileSpec (or equivalent json).

	// Logic for Commands
	switch strings.ToLower(req.Language) {
	case "python", "py", "python3":
		runCmd.Args = []string{"/usr/bin/python3", "main.py"}
		runCmd.CopyIn["main.py"] = CopyIn{Content: req.Code} // Source

	case "c", "c++", "cpp", "cpp17":
		runCmd.Args = []string{"./main"}
		runCmd.CopyIn["main"] = CopyIn{FileID: fileID} // Binary

	case "java":
		// Java needs classpath
		runCmd.Args = []string{"/usr/bin/java", "Main"}
		runCmd.CopyIn["Main.class"] = CopyIn{FileID: fileID} // Binary

	case "javascript", "js", "node":
		runCmd.Args = []string{"/usr/bin/node", "main.js"}
		runCmd.CopyIn["main.js"] = CopyIn{Content: req.Code} // Source
	}

	// Handle Stdin, Stdout, Stderr
	// stdin: from test case input
	// stdout: capture max 10KB
	// stderr: capture max 10KB
	runCmd.Files = []FileSpec{
		{Content: tc.Input},          // fd 0: stdin
		{Name: "stdout", Max: 10240}, // fd 1: stdout
		{Name: "stderr", Max: 10240}, // fd 2: stderr
	}

	return &RunRequest{
		Cmd: []CmdSpec{runCmd},
	}
}

// Data Structures (Matching Spec 3.4/3.5)
type JudgeRequest struct {
	Language    string     `json:"language"`
	Code        string     `json:"code"`
	TestCases   []TestCase `json:"testCases"`
	TimeLimit   int64      `json:"timeLimit"`
	MemoryLimit int64      `json:"memoryLimit"`
}

type TestCase struct {
	Input          string `json:"input"`
	ExpectedOutput string `json:"expectedOutput"`
}

type JudgeResponse struct {
	Status       string           `json:"status"`
	Score        int              `json:"score"`
	MaxScore     int              `json:"maxScore"`
	PassedCount  int              `json:"passedCount"`
	TotalCount   int              `json:"totalCount"`
	TotalTimeMs  int64            `json:"totalTimeMs"`
	MaxMemoryKB  int64            `json:"maxMemoryKb"`
	CompileError string           `json:"compileError"`
	Results      []TestCaseResult `json:"results"`
}

type TestCaseResult struct {
	ID             int    `json:"id"`
	Input          string `json:"input"`
	ExpectedOutput string `json:"expectedOutput"`
	ActualOutput   string `json:"actualOutput"`
	Status         string `json:"status"`
	Passed         bool   `json:"passed"`
	TimeMs         int64  `json:"timeMs"`
	MemoryKB       int64  `json:"memoryKb"`
	Error          string `json:"error"`
}

// Go-Judge API Structures
type RunRequest struct {
	Cmd []CmdSpec `json:"cmd"`
}

type CmdSpec struct {
	Args          []string          `json:"args"`
	Env           []string          `json:"env,omitempty"`
	Files         []FileSpec        `json:"files,omitempty"` // Added for stdin/stdout mapping
	CPULimit      int64             `json:"cpuLimit,omitempty"`
	ClockLimit    int64             `json:"clockLimit,omitempty"`
	MemoryLimit   int64             `json:"memoryLimit,omitempty"`
	ProcLimit     int               `json:"procLimit,omitempty"`
	CopyIn        map[string]CopyIn `json:"copyIn,omitempty"`
	CopyOut       []string          `json:"copyOut,omitempty"`
	CopyOutCached []string          `json:"copyOutCached,omitempty"`
}

type FileSpec struct {
	Content string `json:"content,omitempty"`
	Name    string `json:"name,omitempty"`
	Max     int64  `json:"max,omitempty"`
}

type CopyIn struct {
	Content string `json:"content,omitempty"`
	FileID  string `json:"fileId,omitempty"`
}
type RunResult struct {
	Status     string            `json:"status"`
	ExitStatus int               `json:"exitStatus"`
	Files      map[string]string `json:"files"`
	FileIDs    map[string]string `json:"fileIds"`
	Time       int64             `json:"time"`
	Memory     int64             `json:"memory"`
	Error      string            `json:"error"`
}
