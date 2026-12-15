package fwmanage

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/wangwanjie/gately/internal/demo"
	"github.com/wangwanjie/gately/internal/nftbin"
)

// Exec 执行外部命令，供后端读取与写入防火墙；测试中替换为假实现。
type Exec interface {
	// LookPath 返回命令的绝对路径，找不到时返回空串。
	LookPath(name string) string
	// Run 执行命令并返回标准输出；失败时错误信息包含标准错误内容。
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

// FS 读写防火墙配置文件（fw4 的 UCI 配置），测试中替换为假实现。
type FS interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	Stat(path string) (os.FileInfo, error)
	Rename(oldpath, newpath string) error
}

// Deps 是后端运行依赖，零值不可用，请用 DefaultDeps 或测试中的假实现。
type Deps struct {
	Exec Exec
	FS   FS
	// Now 返回当前时间，测试中固定。
	Now func() time.Time
}

// DefaultDeps 返回使用真实命令与文件系统的依赖。
func DefaultDeps() Deps {
	return Deps{Exec: realExec{}, FS: realFS{}, Now: time.Now}
}

// demoGuard 在演示模式下拒绝写入：演示实例只读，避免访客修改宿主防火墙。
func demoGuard() error { return demo.Check() }

// cmdError 把命令失败转换为错误，保留标准错误内容。
func cmdError(name string, args []string, stderr string, err error) error {
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		if err == nil {
			return nil
		}
		msg = err.Error()
	}
	if len(msg) > 400 {
		msg = msg[:400]
	}
	return &CommandError{Command: name + " " + strings.Join(args, " "), Message: msg, Err: err}
}

// CommandError 是外部命令执行失败的错误，Message 为命令的标准错误。
type CommandError struct {
	Command string
	Message string
	Err     error
}

func (e *CommandError) Error() string { return e.Message }

// Unwrap 返回底层错误，便于 errors.Is 判断超时等。
func (e *CommandError) Unwrap() error { return e.Err }

// IsPermission 判断错误是否为权限不足（没有 root 或缺少 NET_ADMIN）。
func IsPermission(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, s := range []string{"operation not permitted", "permission denied", "you must be root", "must be root"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// PermissionHint 是权限不足时的统一提示。
const PermissionHint = "没有修改防火墙的权限（需要 root；Docker 部署需要 host 网络与 cap_add: NET_ADMIN）"

// realExec 使用系统命令执行。
type realExec struct{}

func (realExec) LookPath(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func (realExec) Run(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, errOut, err := nftbin.Run(ctx, stdin, name, args...)
	if err != nil {
		return out, cmdError(name, args, errOut, err)
	}
	return out, nil
}

// realFS 使用系统文件系统。
type realFS struct{}

func (realFS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// WriteFile 原子写入：先写临时文件再改名，避免 fw4 读到半个文件。
func (realFS) WriteFile(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp := path + ".gately.tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (realFS) Stat(path string) (os.FileInfo, error) { return os.Stat(path) }

func (realFS) Rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }

// runCapture 执行命令并把标准输出按行返回，忽略空行。
func runCapture(ctx context.Context, ex Exec, name string, args ...string) ([]string, error) {
	out, err := ex.Run(ctx, "", name, args...)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimRight(l, "\r"); l != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// runScript 把多行脚本写入命令的标准输入执行，命令需支持 -f -（nft、iptables-restore、ipset restore）。
func runScript(ctx context.Context, ex Exec, name string, args []string, script string) (string, error) {
	if strings.TrimSpace(script) == "" {
		return "", nil
	}
	return ex.Run(ctx, script, name, args...)
}

// trimOut 去掉输出首尾空白。
func trimOut(s string) string { return strings.TrimSpace(s) }

// errUnsupported 表示后端在当前系统不可用。
var errUnsupported = errors.New("当前系统不支持该防火墙后端")
