package restexecutor

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/criyle/go-judge/cmd/go-judge/model"
	"github.com/criyle/go-judge/envexec"
	"github.com/criyle/go-judge/filestore"
	"github.com/criyle/go-judge/worker"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

type judgeHandle struct {
	worker    worker.Worker
	fs        filestore.FileStore
	srcPrefix []string
	logger    *zap.Logger
}

// NewJudgeHandle creates a new judge handle for /judge endpoint
func NewJudgeHandle(worker worker.Worker, fs filestore.FileStore, srcPrefix []string, logger *zap.Logger) Register {
	return &judgeHandle{
		worker:    worker,
		fs:        fs,
		srcPrefix: srcPrefix,
		logger:    logger,
	}
}

func (h *judgeHandle) Register(r *gin.Engine) {
	r.POST("/judge", h.handleJudge)
}

// JudgeRequest defines the input structure
type JudgeRequest struct {
	Language     string     `json:"language"`
	SourceCode   string     `json:"sourceCode"`
	CodeTemplate string     `json:"codeTemplate"` // 题目预设的代码模板
	TestCases    []TestCase `json:"testCases"`
	TimeLimit    int64      `json:"timeLimit"`   // ms
	MemoryLimit  int64      `json:"memoryLimit"` // MB
}

type TestCase struct {
	Input          string  `json:"input"`
	ExpectedOutput string  `json:"expectedOutput"`
	IsPublic       bool    `json:"isPublic"`
	Weight         float64 `json:"weight"`
}

// JudgeResponse defines the output structure
type JudgeResponse struct {
	Status       string       `json:"status"`
	Score        float64      `json:"score"`
	MaxScore     float64      `json:"maxScore"`
	PassedCount  int          `json:"passedCount"`
	TotalCount   int          `json:"totalCount"`
	TotalTimeMs  int64        `json:"totalTimeMs"`
	MaxMemoryKb  int64        `json:"maxMemoryKb"`
	CompileError string       `json:"compileError,omitempty"`
	Results      []CaseResult `json:"results"`
}

type CaseResult struct {
	ID             int    `json:"id"`
	Input          string `json:"input,omitempty"`
	ExpectedOutput string `json:"expectedOutput,omitempty"`
	ActualOutput   string `json:"actualOutput,omitempty"`
	Status         string `json:"status"`
	Passed         bool   `json:"passed"`
	TimeMs         int64  `json:"timeMs"`
	MemoryKb       int64  `json:"memoryKb"`
	Error          string `json:"error,omitempty"`
}

// Language Configuration
type LangConfig struct {
	SrcName    string
	ExeName    string // Name of the executable file to copyOut/copyIn (e.g., "main", "Main.class")
	CompileCmd []string
	RunCmd     []string
}

var langConfigs = map[string]LangConfig{
	"c": {
		SrcName:    "main.c",
		ExeName:    "main",
		CompileCmd: []string{"/usr/bin/gcc", "-O2", "-w", "main.c", "-o", "main", "-lm"},
		RunCmd:     []string{"./main"},
	},
	"cpp": {
		SrcName:    "main.cpp",
		ExeName:    "main",
		CompileCmd: []string{"/usr/bin/g++", "-O2", "-w", "main.cpp", "-o", "main", "-lm"},
		RunCmd:     []string{"./main"},
	},
	"java": {
		SrcName:    "Main.java",
		ExeName:    "Main.class",
		CompileCmd: []string{"/usr/bin/javac", "Main.java"},
		RunCmd:     []string{"/usr/bin/java", "Main"},
	},
	"python": {
		SrcName:    "solution.py",
		ExeName:    "", // Interpreted
		CompileCmd: []string{"/usr/bin/python3", "-m", "py_compile", "solution.py"},
		RunCmd:     []string{"/usr/bin/python3", "solution.py"},
	},
	"javascript": {
		SrcName:    "main.js",
		ExeName:    "",
		CompileCmd: []string{"/usr/bin/node", "--check", "main.js"},
		RunCmd:     []string{"/usr/bin/node", "main.js"},
	},
}

func (h *judgeHandle) handleJudge(c *gin.Context) {
	var req JudgeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	conf, ok := langConfigs[req.Language]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported language"})
		return
	}

	// 合并代码模板和学生代码
	finalCode := mergeCode(req.CodeTemplate, req.SourceCode, req.Language)

	resp := JudgeResponse{
		Results:    make([]CaseResult, 0, len(req.TestCases)),
		MaxScore:   0,
		TotalCount: len(req.TestCases),
		Status:     "Accepted",
	}

	for _, tc := range req.TestCases {
		resp.MaxScore += tc.Weight
	}

	// 1. Compile (or Syntax Check)
	compileReq := &model.Request{
		Cmd: []model.Cmd{{
			Args: conf.CompileCmd,
			Env:  []string{"PATH=/usr/bin:/bin"},
			Files: []*model.CmdFile{
				{Content: strPtr("")}, // stdin empty
				{Name: strPtr("stdout"), Max: intPtr(10240)},
				{Name: strPtr("stderr"), Max: intPtr(10240)},
			},
			CopyIn: map[string]model.CmdFile{
				conf.SrcName: {Content: &finalCode},
			},
			CPULimit:    10 * 1000 * 1000 * 1000, // 10s compile time
			MemoryLimit: 512 * 1024 * 1024,       // 512MB compile memory
			ProcLimit:   50,
			// CopyOutCached will be filled below
		}},
	}

	// If compiled language, we need to copy out the executable
	compiledFileID := ""
	if conf.ExeName != "" {
		compileReq.Cmd[0].CopyOutCached = []string{conf.ExeName}
	}

	// Execute Compile
	compileResults, err := h.runWorker(c.Request.Context(), compileReq)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "compile internal error: " + err.Error()})
		return
	}
	compileResult := compileResults.Results[0]

	if compileResult.ExitStatus != 0 {
		resp.Status = "Compile Error"
		resp.CompileError = compileResult.Files["stderr"]
		c.JSON(http.StatusOK, resp)
		return
	}

	// Capture Executable File ID if needed
	if conf.ExeName != "" {
		if ids, ok := compileResult.FileIDs[conf.ExeName]; ok {
			compiledFileID = ids
			defer h.fs.Remove(ids) // Cleanup after request (use ids value captured)
		} else {
			resp.Status = "Compile Error"
			resp.CompileError = "Executable not found after compilation"
			c.JSON(http.StatusOK, resp)
			return
		}
	}

	// 2. Run Test Cases
	for i, tc := range req.TestCases {
		// Capture loop variable
		tcInput := tc.Input

		res := CaseResult{
			ID:     i + 1,
			Status: "Waiting",
			Passed: false,
		}

		// 只对公开测试用例显示输入输出
		if tc.IsPublic {
			res.Input = tcInput
			res.ExpectedOutput = tc.ExpectedOutput
		}

		runCmd := model.Cmd{
			Args: conf.RunCmd,
			Env:  []string{"PATH=/usr/bin:/bin"},
			Files: []*model.CmdFile{
				{Content: &tcInput},                          // stdin
				{Name: strPtr("stdout"), Max: intPtr(10240)}, // stdout
				{Name: strPtr("stderr"), Max: intPtr(10240)}, // stderr
			},
			CPULimit:    uint64(req.TimeLimit * 1000 * 1000),   // ms -> ns
			MemoryLimit: uint64(req.MemoryLimit * 1024 * 1024), // MB -> bytes
			ProcLimit:   50,
		}

		// Prepare File Inputs (Executable or Source)
		if conf.ExeName != "" {
			// Compiled: CopyIn executable from FileID
			runCmd.CopyIn = map[string]model.CmdFile{
				conf.ExeName: {FileID: &compiledFileID},
			}
		} else {
			// Interpreted: CopyIn source from Content
			runCmd.CopyIn = map[string]model.CmdFile{
				conf.SrcName: {Content: &finalCode},
			}
		}

		runReq := &model.Request{
			Cmd: []model.Cmd{runCmd},
		}

		runResults, err := h.runWorker(c.Request.Context(), runReq)
		if err != nil {
			// Internal error handling
			res.Status = "System Error"
			resp.Results = append(resp.Results, res)
			continue
		}

		runRes := runResults.Results[0]

		// Metrics
		res.TimeMs = int64(runRes.Time) / int64(time.Millisecond)
		res.MemoryKb = int64(runRes.Memory) / 1024
		resp.TotalTimeMs += res.TimeMs
		if res.MemoryKb > resp.MaxMemoryKb {
			resp.MaxMemoryKb = res.MemoryKb
		}

		// Status Logic
		if runRes.Status != model.Status(envexec.StatusAccepted) {
			res.Status = runRes.Status.String()
			res.Error = runRes.Error
		} else if runRes.ExitStatus != 0 {
			res.Status = "Runtime Error"
			res.Error = runRes.Files["stderr"]
		} else {
			// Check Output
			actual := runRes.Files["stdout"]
			if tc.IsPublic {
				res.ActualOutput = actual
			}
			if strings.TrimSpace(actual) == strings.TrimSpace(tc.ExpectedOutput) {
				res.Status = "Accepted"
				res.Passed = true
				resp.PassedCount++
				resp.Score += tc.Weight
			} else {
				res.Status = "Wrong Answer"
			}
		}

		resp.Results = append(resp.Results, res)
	}

	// Final Status update
	if resp.PassedCount == resp.TotalCount {
		resp.Status = "Accepted"
	} else if resp.Status == "Accepted" { // If still accepted but not all passed
		resp.Status = "Wrong Answer"
	}

	c.JSON(http.StatusOK, resp)
}

func (h *judgeHandle) runWorker(ctx context.Context, req *model.Request) (*model.Response, error) {
	// Convert Model Request to Worker Request
	wReq, err := model.ConvertRequest(req, h.srcPrefix)
	if err != nil {
		return nil, err
	}

	// Submit
	rtCh, _ := h.worker.Submit(ctx, wReq)
	rt := <-rtCh

	if rt.Error != nil {
		return nil, rt.Error
	}

	// Convert Response
	res, err := model.ConvertResponse(rt, false) // false = no mmap, strictly json/memory
	if err != nil {
		return nil, err
	}
	return &res, nil
}

// Helper
func strPtr(s string) *string { return &s }
func intPtr(i int64) *int64   { return &i }

// mergeCode 合并代码模板和学生代码
// 支持多种占位符模式：
// 1. 模板中包含占位符 - 替换占位符
// 2. 模板不包含占位符 - 根据语言特性智能合并
func mergeCode(template, studentCode, language string) string {
	// 如果没有模板，直接返回学生代码
	if template == "" {
		return studentCode
	}

	// 如果没有学生代码，直接返回模板
	if studentCode == "" {
		return template
	}

	// 定义占位符列表（按优先级排序）
	placeholders := []string{
		"{{CODE}}",
		"{{ CODE }}",
		"/* YOUR CODE HERE */",
		"// YOUR CODE HERE",
		"# YOUR CODE HERE",
		"/* 请在此处编写代码 */",
		"// 请在此处编写代码",
		"# 请在此处编写代码",
	}

	// 尝试替换占位符
	for _, placeholder := range placeholders {
		if strings.Contains(template, placeholder) {
			return strings.Replace(template, placeholder, studentCode, 1)
		}
	}

	// 没有找到占位符，根据语言特性合并代码
	switch language {
	case "c", "cpp":
		// C/C++: 模板通常包含 #include 和函数声明，学生代码是函数实现
		return template + "\n\n" + studentCode
	case "java":
		// Java: 需要特殊处理，学生代码可能是方法实现
		// 如果模板包含类定义，尝试在类的最后一个 } 前插入学生代码
		lastBrace := strings.LastIndex(template, "}")
		if lastBrace > 0 {
			return template[:lastBrace] + "\n" + studentCode + "\n" + template[lastBrace:]
		}
		return template + "\n" + studentCode
	case "python", "javascript":
		// Python/JS: 直接追加
		return template + "\n\n" + studentCode
	default:
		return template + "\n\n" + studentCode
	}
}
