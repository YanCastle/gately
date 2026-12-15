package fwmanage

// 本文件是 fwmanage 各后端测试共用的假实现：FakeExec 替换外部命令，FakeFS 替换配置文件读写。
// 测试放在 package fwmanage 内（而不是 fwmanage_test）即可直接使用。

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// FakeCall 记录一次命令调用。
type FakeCall struct {
	Name  string
	Args  []string
	Stdin string
}

// Line 返回调用的完整命令行。
func (c FakeCall) Line() string { return strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " ")) }

type fakeResponse struct {
	prefix string
	stdout string
	stderr string
	err    error
}

// FakeExec 是 Exec 的测试实现：按命令行前缀返回预置输出，并记录全部调用。
type FakeExec struct {
	mu        sync.Mutex
	bins      map[string]string
	responses []fakeResponse
	handler   func(name string, args []string, stdin string) (string, string, error)
	calls     []FakeCall
}

// NewFakeExec 创建空的假命令执行器。
func NewFakeExec() *FakeExec { return &FakeExec{bins: map[string]string{}} }

// Bin 声明命令存在，返回自身便于链式调用。
func (f *FakeExec) Bin(name, path string) *FakeExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path == "" {
		path = "/usr/sbin/" + name
	}
	f.bins[name] = path
	return f
}

// On 预置一条成功输出，prefix 为命令行前缀（如 "nft -j list ruleset"）。后注册的优先匹配。
func (f *FakeExec) On(prefix, stdout string) *FakeExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.responses = append(f.responses, fakeResponse{prefix: prefix, stdout: stdout})
	return f
}

// OnErr 预置一条失败输出。
func (f *FakeExec) OnErr(prefix, stderr string, err error) *FakeExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err == nil {
		err = fmt.Errorf("exit status 1")
	}
	f.responses = append(f.responses, fakeResponse{prefix: prefix, stderr: stderr, err: err})
	return f
}

// Handler 设置动态处理函数，优先于预置输出。
func (f *FakeExec) Handler(h func(name string, args []string, stdin string) (string, string, error)) *FakeExec {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handler = h
	return f
}

// LookPath 实现 Exec。
func (f *FakeExec) LookPath(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.bins[name]
}

// Run 实现 Exec。
func (f *FakeExec) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	f.mu.Lock()
	call := FakeCall{Name: name, Args: append([]string(nil), args...), Stdin: stdin}
	f.calls = append(f.calls, call)
	h := f.handler
	resp := append([]fakeResponse(nil), f.responses...)
	f.mu.Unlock()
	line := call.Line()
	if h != nil {
		out, errOut, err := h(name, args, stdin)
		if err != nil {
			msg := strings.TrimSpace(errOut)
			if msg == "" {
				msg = err.Error()
			}
			return out, &CommandError{Command: line, Message: msg, Err: err}
		}
		return out, nil
	}
	for i := len(resp) - 1; i >= 0; i-- {
		r := resp[i]
		if !strings.HasPrefix(line, r.prefix) {
			continue
		}
		if r.err != nil {
			msg := strings.TrimSpace(r.stderr)
			if msg == "" {
				msg = r.err.Error()
			}
			return r.stdout, &CommandError{Command: line, Message: msg, Err: r.err}
		}
		return r.stdout, nil
	}
	return "", &CommandError{Command: line, Message: "unexpected command: " + line}
}

// Calls 返回全部调用记录。
func (f *FakeExec) Calls() []FakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]FakeCall(nil), f.calls...)
}

// Called 判断是否调用过包含 sub 的命令。
func (f *FakeExec) Called(sub string) bool {
	for _, c := range f.Calls() {
		if strings.Contains(c.Line(), sub) {
			return true
		}
	}
	return false
}

// LastCall 返回最后一次调用，没有时返回零值。
func (f *FakeExec) LastCall() FakeCall {
	calls := f.Calls()
	if len(calls) == 0 {
		return FakeCall{}
	}
	return calls[len(calls)-1]
}

// FakeFS 是 FS 的测试实现。
type FakeFS struct {
	mu    sync.Mutex
	files map[string][]byte
	modes map[string]os.FileMode
}

// NewFakeFS 创建空的假文件系统。
func NewFakeFS() *FakeFS { return &FakeFS{files: map[string][]byte{}, modes: map[string]os.FileMode{}} }

// Set 写入文件内容。
func (f *FakeFS) Set(path, data string) *FakeFS {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = []byte(data)
	return f
}

// Get 读取文件内容。
func (f *FakeFS) Get(path string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[path]
	return string(b), ok
}

// ReadFile 实现 FS。
func (f *FakeFS) ReadFile(path string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), b...), nil
}

// WriteFile 实现 FS。
func (f *FakeFS) WriteFile(path string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = append([]byte(nil), data...)
	return nil
}

// Stat 实现 FS。
func (f *FakeFS) Stat(path string) (os.FileInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return fakeFileInfo{name: path, size: int64(len(b)), mode: 0o644}, nil
}

// Rename 实现 FS。
func (f *FakeFS) Rename(oldpath, newpath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[oldpath]
	if !ok {
		return os.ErrNotExist
	}
	f.files[newpath] = b
	delete(f.files, oldpath)
	return nil
}

type fakeFileInfo struct {
	name string
	size int64
	mode os.FileMode
}

func (i fakeFileInfo) Name() string       { return i.name }
func (i fakeFileInfo) Size() int64        { return i.size }
func (i fakeFileInfo) Mode() os.FileMode  { return i.mode }
func (i fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (i fakeFileInfo) IsDir() bool        { return false }
func (i fakeFileInfo) Sys() any           { return nil }
