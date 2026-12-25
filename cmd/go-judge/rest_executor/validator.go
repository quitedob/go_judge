package restexecutor

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/criyle/go-judge/cmd/go-judge/model"
)

const validatorScript = `
import ast
import sys
import re

class SecurityError(Exception):
    pass

def validate_python(code):
    class SecurityVisitor(ast.NodeVisitor):
        def visit_Import(self, node):
            for alias in node.names:
                name = alias.name.split('.')[0]
                if name in ['os', 'sys', 'subprocess', 'shutil', 'socket', 'pty', 'fcntl']:
                    raise SecurityError(f"Forbidden import: {alias.name}")
            self.generic_visit(node)

        def visit_ImportFrom(self, node):
            if node.module:
                name = node.module.split('.')[0]
                if name in ['os', 'sys', 'subprocess', 'shutil', 'socket', 'pty', 'fcntl']:
                    raise SecurityError(f"Forbidden import from: {node.module}")
            self.generic_visit(node)

        def visit_Call(self, node):
            if isinstance(node.func, ast.Name):
                if node.func.id in ['eval', 'exec', 'open', '__import__', 'compile']:
                    raise SecurityError(f"Forbidden function: {node.func.id}")
            self.generic_visit(node)
        
        def visit_Attribute(self, node):
            if node.attr in ['__bases__', '__subclasses__', '__mro__', '__dict__']:
                raise SecurityError(f"Forbidden attribute access: {node.attr}")
            self.generic_visit(node)

    try:
        tree = ast.parse(code)
        SecurityVisitor().visit(tree)
    except SyntaxError:
        pass 
    except SecurityError as e:
        print(f"SECURITY_VIOLATION: {e}")
        sys.exit(1)

def validate_cpp(code):
    # Regex to match C-style comments and strings
    # Group 1: Double quoted string "..." handling escapes
    # Group 2: Single quoted string '...' handling escapes
    # Group 3: Block Comment /* ... */
    # Group 4: Line Comment // ...
    pattern = r'("(\\.|[^"\\\n])*")|(\'(\\.|[^\'\\\n])*\')|(/\*[\s\S]*?\*/)|(//.*)'
    r = re.compile(pattern)
    
    # Replace comments with space, strings with empty string (to ignore content inside)
    def replacer(match):
        return " "
        
    clean_code = r.sub(replacer, code)
    
    forbidden_funcs = ['system', 'fork', 'execv', 'execve', 'popen', 'kill']
    for func in forbidden_funcs:
        if re.search(r'\b' + func + r'\b', clean_code):
             print(f"SECURITY_VIOLATION: Forbidden function '{func}'")
             sys.exit(1)

    forbidden_headers = ['unistd.h', 'sys/types.h', 'sys/stat.h', 'sys/wait.h']
    for header in forbidden_headers:
         if re.search(r'#\s*include\s*[<"]' + header + r'[>"]', clean_code):
             print(f"SECURITY_VIOLATION: Forbidden header '{header}'")
             sys.exit(1)

def validate_java(code):
    # Java comment stripping
    pattern = r'("(\\.|[^"\\\n])*")|(/\*[\s\S]*?\*/)|(//.*)'
    r = re.compile(pattern)
    def replacer(match):
        return " "
    clean_code = r.sub(replacer, code)
    
    # Check for dangerous classes
    forbidden = [
        r'java\.io', r'java\.net', r'java\.lang\.reflect',
        r'ProcessBuilder', r'Runtime\.getRuntime',
    ]
    for item in forbidden:
        if re.search(item, clean_code):
            print(f"SECURITY_VIOLATION: Forbidden Java usage '{item}'")
            sys.exit(1)

def validate_javascript(code):
    # JS comment stripping
    pattern = r'("(\\.|[^"\\\n])*")|(\'(\\.|[^\'\\\n])*\')|(/\*[\s\S]*?\*/)|(//.*)'
    r = re.compile(pattern)
    def replacer(match):
        return " "
    clean_code = r.sub(replacer, code)
    
    forbidden = [
        r"require\s*\(\s*['\"]child_process['\"]\s*\)",
        r"require\s*\(\s*['\"]fs['\"]\s*\)",
        r"process\.binding",
        r"process\.kill", 
        r"eval\s*\(",
        r"exec\s*\(",
        r"spawn\s*\("
    ]
    for item in forbidden:
        if re.search(item, clean_code):
             print(f"SECURITY_VIOLATION: Forbidden JavaScript usage '{item}'")
             sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(0)
    
    lang = sys.argv[1]
    code = sys.stdin.read()
    
    try:
        if lang == 'python':
            validate_python(code)
        elif lang == 'cpp':
            validate_cpp(code)
        elif lang == 'java':
            validate_java(code)
        elif lang == 'javascript':
            validate_javascript(code)
    except Exception as e:
        # On script error, default to fail safe
        print(f"INTERNAL_ERROR: {e}")
        sys.exit(1)
    
    print("OK")
    sys.exit(0)
`

func Validate(req *model.Request) error {
	for _, cmd := range req.Cmd {
		// Check copyIn files
		for name, file := range cmd.CopyIn {
			if file.Content != nil {
				content := stringifyContent(file.Content)
				if err := checkContent(name, content); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func stringifyContent(c *string) string {
	if c == nil {
		return ""
	}
	return *c
}

func checkContent(filename string, content string) error {
	ext := strings.ToLower(filepath.Ext(filename))
	var lang string
	switch ext {
	case ".py":
		lang = "python"
	case ".c", ".cpp", ".cc", ".cxx":
		lang = "cpp"
	case ".java":
		lang = "java"
	case ".js":
		lang = "javascript"
	default:
		return nil
	}
	return runSecurityCheck(lang, content)
}

func runSecurityCheck(lang string, content string) error {
	cmd := exec.Command("python", "-c", validatorScript, lang)
	cmd.Stdin = strings.NewReader(content)
	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	
	err := cmd.Run()
	output := out.String()
	
	if err != nil {
		if strings.Contains(output, "SECURITY_VIOLATION") {
			return fmt.Errorf("security check failed: %s", strings.TrimSpace(output))
		}
		if strings.Contains(output, "INTERNAL_ERROR") {
			return fmt.Errorf("security check internal error: %s", strings.TrimSpace(output))
		}
		// If python fails for other reasons (not found, etc), strictly we should fail.
		return fmt.Errorf("security check execution error: %v, stderr: %s", err, stderr.String())
	}
	return nil
}
