package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// install_tool lets an agent install a missing security tool or library at
// runtime. Installs land in <dataDir>/tools (persisted with state save) for
// pip/npm/binary; apt installs live only in the current container. The tool
// never runs a shell: package names and URLs are validated and exec.Command is
// called with fixed argv.
const (
	installToolTimeout      = 4 * time.Minute
	installToolOutputMax    = 8 << 10
	installToolBinaryMax    = 128 << 20
	installToolBinDirName   = "tools/bin"
	installToolPyDirName    = "tools/py"
	installToolNPMDirName   = "tools/npm"
	installToolNPMBinSubdir = "node_modules/.bin"
)

var (
	installPipRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+\-]*(?:\[[A-Za-z0-9_,.\-]+\])?(?:(?:==|>=|<=|~=|!=|>|<)[A-Za-z0-9._*+\-]+)?$`)
	installNPMRe   = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._\-]*/)?[A-Za-z0-9][A-Za-z0-9._\-]*(?:@[A-Za-z0-9._^~<>=*\-]+)?$`)
	installAptRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]+$`)
	installNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]*$`)
	installSHARe   = regexp.MustCompile(`^[A-Fa-f0-9]{64}$`)
	installMu      sync.Mutex
	installURLHost = map[string]bool{
		"github.com":                           true,
		"raw.githubusercontent.com":            true,
		"objects.githubusercontent.com":        true,
		"release-assets.githubusercontent.com": true,
		"gitlab.com":                           true,
	}
)

type installToolInput struct {
	Name    string `json:"name"`
	Manager string `json:"manager"`
	Package string `json:"package"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

func (s *Server) toolInstallTool() actool.CoreTool {
	return wrTool("install_tool",
		"Install a missing tool or library at runtime so Bash agents can use it. manager=pip installs a Python package into the persistent tools dir; manager=npm installs an npm package (global-style bin links); manager=apt installs a Debian package (current container only); manager=binary downloads one executable from github.com/gitlab.com/githubusercontent.com (https, optional sha256) into the persistent tools dir. After install, the command is on PATH for non-sandbox Bash. In required sandbox mode, worker containers are separate: download into the task workspace instead (curl to ./bin, chmod +x, add ./bin to PATH). Package names and URLs are validated; no shell runs.",
		objSchema(map[string]any{
			"manager": strParam("pip | npm | apt | binary"),
			"package": strParam("package name/spec for pip, npm or apt (with optional version, e.g. package==1.2.3)"),
			"name":    strParam("binary manager: executable name to install; other managers: optional command to verify on PATH"),
			"url":     strParam("binary manager: https URL of a single executable file"),
			"sha256":  strParam("binary manager: optional expected SHA-256 hex digest"),
		}, "manager"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a installToolInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			res, err := s.installTool(ctx, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(res)
		})
}

func (s *Server) installTool(ctx context.Context, a installToolInput) (map[string]any, error) {
	a.Manager = strings.ToLower(strings.TrimSpace(a.Manager))
	a.Name = strings.TrimSpace(a.Name)
	a.Package = strings.TrimSpace(a.Package)
	a.URL = strings.TrimSpace(a.URL)
	a.SHA256 = strings.ToLower(strings.TrimSpace(a.SHA256))
	if a.Name != "" && !installNameRe.MatchString(a.Name) {
		return nil, errors.New("name must be a simple command name (letters, digits, dot, underscore, hyphen)")
	}
	installMu.Lock()
	defer installMu.Unlock()

	toolsDir := ""
	if s != nil && strings.TrimSpace(s.dataDir) != "" {
		toolsDir = filepath.Join(s.dataDir, "tools")
	} else {
		toolsDir = filepath.Join(os.TempDir(), "artex-tools")
	}
	binDir := filepath.Join(toolsDir, "bin")
	pyDir := filepath.Join(toolsDir, "py")
	npmDir := filepath.Join(toolsDir, "npm")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return nil, fmt.Errorf("create tools bin dir: %w", err)
	}
	if err := os.MkdirAll(pyDir, 0o755); err != nil {
		return nil, fmt.Errorf("create tools py dir: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, installToolTimeout)
	defer cancel()

	var (
		output string
		notes  []string
		path   string
	)
	switch a.Manager {
	case "pip":
		if !installPipRe.MatchString(a.Package) {
			return nil, errors.New("invalid pip package spec")
		}
		out, err := runInstallCommand(ctx, nil, "python3", "-m", "pip", "install", "--no-cache-dir",
			"--disable-pip-version-check", "--target", pyDir, a.Package)
		output = out
		if err != nil {
			return nil, err
		}
		if wout, werr := runInstallCommand(ctx, nil, "python3", "-c", pipWrapperScript, pyDir, binDir); werr != nil {
			notes = append(notes, "pip package installed but entry-point wrappers failed: "+werr.Error()+" "+wout)
		}
		addInstallPaths(binDir, pyDir, "")
		notes = append(notes, "Python packages load from "+pyDir+" via PYTHONPATH; console scripts are linked in "+binDir)
	case "npm":
		if !installNPMRe.MatchString(a.Package) {
			return nil, errors.New("invalid npm package spec")
		}
		if err := os.MkdirAll(npmDir, 0o755); err != nil {
			return nil, fmt.Errorf("create npm dir: %w", err)
		}
		out, err := runInstallCommand(ctx, nil, "npm", "install", "--prefix", npmDir, "--no-audit", "--no-fund", a.Package)
		output = out
		if err != nil {
			return nil, err
		}
		addInstallPaths(binDir, "", filepath.Join(npmDir, installToolNPMBinSubdir))
		notes = append(notes, "npm package installed under "+npmDir+"; bin links are on PATH")
	case "apt":
		if !installAptRe.MatchString(a.Package) {
			return nil, errors.New("invalid apt package name")
		}
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		if out, err := runInstallCommand(ctx, env, "apt-get", "update", "-qq"); err != nil {
			output = out
			return nil, err
		}
		out, err := runInstallCommand(ctx, env, "apt-get", "install", "-y", "-qq", "--no-install-recommends", a.Package)
		output = out
		if err != nil {
			return nil, err
		}
		notes = append(notes, "apt packages are installed in the current container only and are not kept after a runner restart; prefer pip/npm/binary for durable installs")
	case "binary":
		if !installNameRe.MatchString(a.Name) {
			return nil, errors.New("binary install requires a valid name")
		}
		if a.SHA256 != "" && !installSHARe.MatchString(a.SHA256) {
			return nil, errors.New("sha256 must be a 64-character hex digest")
		}
		dest := filepath.Join(binDir, a.Name)
		if err := downloadInstallBinary(ctx, a.URL, dest, a.SHA256); err != nil {
			return nil, err
		}
		addInstallPaths(binDir, "", "")
		path = dest
		notes = append(notes, "binary saved to "+dest+" and added to PATH")
	default:
		return nil, errors.New("manager must be pip, npm, apt or binary")
	}

	verifyName := a.Name
	if verifyName == "" && a.Manager == "pip" {
		verifyName = installVerifyNameFromPackage(a.Package)
	}
	if verifyName == "" && a.Manager == "binary" {
		verifyName = a.Name
	}
	verified := false
	if verifyName != "" {
		if p, err := exec.LookPath(verifyName); err == nil {
			verified = true
			if path == "" {
				path = p
			}
		} else if a.Manager == "binary" {
			verified = true // path was set above
		}
	}
	res := map[string]any{
		"ok":       true,
		"manager":  a.Manager,
		"package":  a.Package,
		"verified": verified,
		"output":   tailString(strings.TrimSpace(output), installToolOutputMax),
	}
	if a.URL != "" {
		res["url"] = a.URL
	}
	if path != "" {
		res["path"] = path
	}
	if verifyName != "" {
		res["command"] = verifyName
	}
	if len(notes) > 0 {
		res["notes"] = notes
	}
	return res, nil
}

// installVerifyNameFromPackage guesses the command a pip package installs.
func installVerifyNameFromPackage(spec string) string {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexAny(spec, "["); i >= 0 {
		spec = spec[:i]
	}
	for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<"} {
		if i := strings.Index(spec, sep); i >= 0 {
			spec = spec[:i]
		}
	}
	if !installNameRe.MatchString(spec) {
		return ""
	}
	return spec
}

// runInstallCommand runs a fixed argv (no shell) and returns the combined
// output tail, limited to installToolOutputMax.
func runInstallCommand(ctx context.Context, extraEnv []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var buf tailBuffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return out, fmt.Errorf("%s timed out after %s", name, installToolTimeout)
		}
		if out != "" {
			return out, fmt.Errorf("%s failed: %v: %s", name, err, tailString(out, 1200))
		}
		return out, fmt.Errorf("%s failed: %v", name, err)
	}
	return out, nil
}

// tailBuffer keeps only the last installToolOutputMax bytes written.
type tailBuffer struct {
	buf []byte
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.buf = append(b.buf, p...)
	if len(b.buf) > installToolOutputMax {
		b.buf = append(b.buf[:0], b.buf[len(b.buf)-installToolOutputMax:]...)
	}
	return len(p), nil
}

func (b *tailBuffer) String() string { return string(b.buf) }

func tailString(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	// Avoid cutting a UTF-8 rune.
	for len(s) > 0 && s[0]&0xC0 == 0x80 {
		s = s[1:]
	}
	return "…" + s
}

// pipWrapperScript creates console_scripts launchers in binDir for every
// dist-info entry_points.txt under pyDir, so --target installs act like normal
// commands. argv: pyDir binDir.
const pipWrapperScript = `
import configparser, glob, os, stat, sys
py_dir, bin_dir = sys.argv[1], sys.argv[2]
os.makedirs(bin_dir, exist_ok=True)
for ep in glob.glob(os.path.join(py_dir, "*.dist-info", "entry_points.txt")):
    cp = configparser.ConfigParser()
    try:
        cp.read(ep, encoding="utf-8")
    except Exception:
        continue
    if not cp.has_section("console_scripts"):
        continue
    for name, value in cp.items("console_scripts"):
        if not name or "/" in name or "\\" in name or name in (".", ".."):
            continue
        target = value.split("[")[0].strip()
        if ":" not in target:
            continue
        mod, attr = target.split(":", 1)
        mod, attr = mod.strip(), attr.strip()
        if not mod or not attr:
            continue
        body = (
            "#! /usr/bin/env python3\n"
            "import importlib, sys\n"
            "sys.path.insert(0, " + repr(py_dir) + ")\n"
            "def _main():\n"
            "    obj = importlib.import_module(" + repr(mod) + ")\n"
            "    for part in " + repr(attr.split(".")) + ":\n"
            "        obj = getattr(obj, part)\n"
            "    return obj()\n"
            "if __name__ == '__main__':\n"
            "    sys.exit(_main())\n"
        )
        dest = os.path.join(bin_dir, name)
        try:
            with open(dest, "w", encoding="utf-8") as f:
                f.write(body)
            os.chmod(dest, 0o755)
        except OSError:
            pass
`

func downloadInstallBinary(ctx context.Context, rawURL, dest, wantSHA string) error {
	if rawURL == "" {
		return errors.New("binary install requires url")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("url must be an https URL")
	}
	host := strings.ToLower(u.Hostname())
	if !installURLHost[host] {
		return fmt.Errorf("binary downloads are allowed only from github.com, githubusercontent.com and gitlab.com hosts (got %s); use pip/npm/apt for other sources or download into the task workspace", host)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ARTEX install_tool")
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".install-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, installToolBinaryMax+1))
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	if n > installToolBinaryMax {
		return fmt.Errorf("binary is larger than %d bytes; download an archive or install with pip/npm/apt", installToolBinaryMax)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if wantSHA != "" && !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("sha256 mismatch: got %s", got)
	}
	if err := os.Chmod(tmpName, 0o755); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return err
	}
	return nil
}

// addInstallPaths prepends the persistent tool directories to the server
// process PATH/PYTHONPATH so locally spawned Bash agents inherit them.
func addInstallPaths(binDir, pyDir, npmBinDir string) {
	var dirs []string
	for _, d := range []string{binDir, npmBinDir} {
		if strings.TrimSpace(d) != "" {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) > 0 {
		prependEnvPath("PATH", dirs...)
	}
	if strings.TrimSpace(pyDir) != "" {
		prependEnvPath("PYTHONPATH", pyDir)
	}
}

func prependEnvPath(key string, dirs ...string) {
	cur := os.Getenv(key)
	parts := strings.Split(cur, string(os.PathListSeparator))
	have := map[string]bool{}
	for _, p := range parts {
		have[p] = true
	}
	var add []string
	for _, d := range dirs {
		if d != "" && !have[d] {
			have[d] = true
			add = append(add, d)
		}
	}
	if len(add) == 0 {
		return
	}
	next := strings.Join(add, string(os.PathListSeparator))
	if cur != "" {
		next += string(os.PathListSeparator) + cur
	}
	_ = os.Setenv(key, next)
}

// setupInstallPaths prepares the persistent tools dirs at startup and adds
// them to PATH/PYTHONPATH so tools installed before a restart stay visible.
func (s *Server) setupInstallPaths() {
	if s == nil || strings.TrimSpace(s.dataDir) == "" {
		return
	}
	toolsDir := filepath.Join(s.dataDir, "tools")
	binDir := filepath.Join(toolsDir, "bin")
	pyDir := filepath.Join(toolsDir, "py")
	npmBin := filepath.Join(toolsDir, "npm", installToolNPMBinSubdir)
	_ = os.MkdirAll(binDir, 0o755)
	_ = os.MkdirAll(pyDir, 0o755)
	addInstallPaths(binDir, pyDir, npmBin)
}

// make sure bytes is used even if future edits drop a buffer use
var _ = bytes.MinRead
