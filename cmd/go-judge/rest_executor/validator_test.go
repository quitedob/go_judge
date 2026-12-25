package restexecutor

import (
	"strings"
	"testing"

	"github.com/criyle/go-judge/cmd/go-judge/model"
)

func TestValidate(t *testing.T) {
	strPtr := func(s string) *string { return &s }

	tests := []struct {
		name    string
		req     *model.Request
		wantErr bool
	}{
		{
			name: "Valid Python",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.py": {Content: strPtr("print('hello')")},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "Malicious Python - os import",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.py": {Content: strPtr("import os; os.system('ls')")},
						},
					},
				},
			},
			wantErr: true,
		},
        {
			name: "Malicious Python - obscure import",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.py": {Content: strPtr("__import__('os').system('ls')")},
						},
					},
				},
			},
            // blocked by visit_Call check on __import__
			wantErr: true,
		},
        {
			name: "Malicious Python - class traversal",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.py": {Content: strPtr("print([].__class__.__bases__[0].__subclasses__())")},
						},
					},
				},
			},
            // blocked by visit_Attribute check on __bases__/__subclasses__
			wantErr: true,
		},
		{
			name: "Valid C++",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.cpp": {Content: strPtr("#include <iostream>\nint main() { return 0; }")},
						},
					},
				},
			},
			wantErr: false,
		},
        {
			name: "Valid C++ - false positive check",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.cpp": {Content: strPtr(`
                                #include <iostream>
                                // system("rm -rf /")
                                /* 
                                   execv(...)
                                */
                                int main() { 
                                    const char* s = "system";
                                    std::cout << "Make sure system calls are ignored in strings" << std::endl;
                                    return 0; 
                                }`)},
						},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "Malicious C++ - system",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.cpp": {Content: strPtr("#include <stdlib.h>\nint main() { system(\"rm -rf *\"); return 0; }")},
						},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "Malicious C++ - forbidden header",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"main.cpp": {Content: strPtr("#include <unistd.h>")},
						},
					},
				},
			},
			wantErr: true,
		},
        {
			name: "Malicious Java - ProcessBuilder",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"Main.java": {Content: strPtr(`
                                public class Main {
                                    public static void main(String[] args) {
                                        new ProcessBuilder("rm", "-rf", "/");
                                    }
                                }
                            `)},
						},
					},
				},
			},
			wantErr: true,
		},
        {
			name: "Valid Java - String literals false positive check",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"Main.java": {Content: strPtr(`
                                public class Main {
                                    public static void main(String[] args) {
                                        String s = "new ProcessBuilder";
                                        // ProcessBuilder pb = ...
                                    }
                                }
                            `)},
						},
					},
				},
			},
			wantErr: false,
		},
        {
			name: "Malicious JS - child_process",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"index.js": {Content: strPtr("require('child_process').exec('rm')")},
						},
					},
				},
			},
			wantErr: true,
		},
        {
			name: "Valid JS - False positive check",
			req: &model.Request{
				Cmd: []model.Cmd{
					{
						CopyIn: map[string]model.CmdFile{
							"index.js": {Content: strPtr("var s = \"require('child_process')\"; // require('fs')")},
						},
					},
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.req)
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && tt.wantErr {
				if !strings.Contains(err.Error(), "security check failed") {
					t.Errorf("Validate() error message = %v, want substring 'security check failed'", err)
				}
			}
		})
	}
}
