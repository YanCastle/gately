package webservice

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/wangwanjie/gately/internal/httpcompress"
)

// writeTestFile 写入测试文件，自动创建目录。
func writeTestFile(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func brotliBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	if _, err := bw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := bw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// staticRequest 用指定方法与请求头调用处理器。
func staticRequest(h http.Handler, method, path, accept, rng string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/", nil)
	req.URL = &url.URL{Path: path}
	if accept != "" {
		req.Header.Set("Accept-Encoding", accept)
	}
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// newPrecompressedHandler 创建开启压缩的静态站点处理器。
func newPrecompressedHandler(t *testing.T, root string) http.Handler {
	t.Helper()
	h := &siteHandler{}
	return h.newStatic(Site{Enable: true, Type: TypeStatic, Root: root, Compress: true, ListDir: true})
}

func decode(t *testing.T, enc string, raw []byte) []byte {
	t.Helper()
	switch enc {
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return out
	case "gzip":
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		out, err := io.ReadAll(zr)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	return raw
}

// 同时存在 .br 与 .gz 时优先 br；Content-Type 按原文件名、Content-Length 按压缩文件大小。
func TestStaticPrecompressedPrefersBrotli(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("console.log('hello');\n", 200))
	br := brotliBytes(t, body)
	gz := gzipBytes(t, body)
	writeTestFile(t, filepath.Join(root, "app.js"), body)
	writeTestFile(t, filepath.Join(root, "app.js.br"), br)
	writeTestFile(t, filepath.Join(root, "app.js.gz"), gz)

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/app.js", "br, gzip", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("状态码 = %d", rec.Code)
	}
	if enc := rec.Header().Get("Content-Encoding"); enc != "br" {
		t.Fatalf("应优先 br，实际 %q", enc)
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(br)) {
		t.Fatalf("Content-Length = %q，期望 %d", got, len(br))
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if vary := rec.Header().Values("Vary"); !strings.Contains(strings.Join(vary, ","), "Accept-Encoding") {
		t.Fatalf("缺少 Vary: Accept-Encoding: %v", vary)
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("br 解压内容不符")
	}
}

// 客户端只接受 gzip 或没有 .br 文件时使用 .gz。
func TestStaticPrecompressedGzipFallback(t *testing.T) {
	body := []byte(strings.Repeat("body { color: red; }\n", 200))
	gz := gzipBytes(t, body)

	for _, tc := range []struct {
		name   string
		accept string
		brFile bool
	}{
		{"只接受 gzip", "gzip", true},
		{"只接受 gzip 且没有 .br", "gzip", false},
		{"br 被 q=0 拒绝", "br;q=0, gzip", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, filepath.Join(root, "app.css"), body)
			writeTestFile(t, filepath.Join(root, "app.css.gz"), gz)
			if tc.brFile {
				writeTestFile(t, filepath.Join(root, "app.css.br"), brotliBytes(t, body))
			}
			rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/app.css", tc.accept, "")
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
				t.Fatalf("应返回 gzip: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
			}
			if got := decode(t, "gzip", rec.Body.Bytes()); !bytes.Equal(got, body) {
				t.Fatal("gzip 解压内容不符")
			}
		})
	}
}

// 没有预压缩文件时按客户端接受的编码生成缓存（br 优先），并写入原文件同目录。
func TestStaticPrecompressedGeneratesWhenMissing(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("plain text\n", 100))
	src := filepath.Join(root, "a.txt")
	writeTestFile(t, src, body)

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/a.txt", "br, gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("缺少缓存时应生成并返回 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("br 内容不符")
	}
	if _, err := os.Stat(src + ".br"); err != nil {
		t.Fatalf("应在原文件同目录生成 .br: %v", err)
	}
	if _, err := os.Stat(src + ".gz"); !os.IsNotExist(err) {
		t.Fatal("只接受 br 时不应生成 .gz")
	}

	// 只接受 gzip 时生成 .gz，复用已有的 .br 不重新生成
	brBefore, _ := os.Stat(src + ".br")
	rec = staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/a.txt", "gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("只接受 gzip 时应生成并返回 gzip: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "gzip", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("gzip 内容不符")
	}
	if _, err := os.Stat(src + ".gz"); err != nil {
		t.Fatalf("应在原文件同目录生成 .gz: %v", err)
	}
	if brAfter, err := os.Stat(src + ".br"); err != nil || !brAfter.ModTime().Equal(brBefore.ModTime()) {
		t.Fatal("已有 .br 不应被重新生成")
	}
}

// 源文件更新后缓存过期，下一次请求重新生成并返回新内容。
func TestStaticPrecompressedRegeneratesAfterSourceChange(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "app.js")
	writeTestFile(t, src, []byte(strings.Repeat("old();\n", 200)))
	h := newPrecompressedHandler(t, root)

	if rec := staticRequest(h, http.MethodGet, "/app.js", "br", ""); rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("首次请求应生成 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	// 让缓存看起来比源文件旧，模拟源文件已更新
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(src+".br", old, old); err != nil {
		t.Fatal(err)
	}
	body2 := []byte(strings.Repeat("new();\n", 200))
	writeTestFile(t, src, body2)

	rec := staticRequest(h, http.MethodGet, "/app.js", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("源文件更新后应重新生成 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body2) {
		t.Fatal("重新生成的内容不是新版本")
	}
	if st, err := os.Stat(src + ".br"); err != nil || !st.ModTime().After(old) {
		t.Fatal("缓存修改时间应更新")
	}
}

// 低于下限的小文件不生成缓存，也不压缩。
func TestStaticPrecompressedSkipsSmallFiles(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "small.txt")
	writeTestFile(t, src, []byte("small"))

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/small.txt", "br, gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("小文件不应压缩: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if _, err := os.Stat(src + ".br"); !os.IsNotExist(err) {
		t.Fatal("小文件不应生成 .br")
	}
}

// 图片等本来已压缩的内容不生成缓存。
func TestStaticPrecompressedSkipsBinaryTypes(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "logo.png")
	writeTestFile(t, src, bytes.Repeat([]byte{0x89, 'P', 'N', 'G'}, 300))

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/logo.png", "br, gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("图片不应压缩: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if _, err := os.Stat(src + ".br"); !os.IsNotExist(err) {
		t.Fatal("图片不应生成 .br")
	}
}

// 站点目录只读时生成失败，回退到实时压缩。
func TestStaticPrecompressedReadOnlyFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root 不受目录权限限制")
	}
	root := t.TempDir()
	body := []byte(strings.Repeat("read only\n", 200))
	src := filepath.Join(root, "a.txt")
	writeTestFile(t, src, body)
	if err := os.Chmod(root, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(root, 0o755) }()

	h := httpcompress.Handler(newPrecompressedHandler(t, root))
	rec := staticRequest(h, http.MethodGet, "/a.txt", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("只读目录应回退实时压缩: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("回退内容不符")
	}
	if _, err := os.Stat(src + ".br"); !os.IsNotExist(err) {
		t.Fatal("只读目录不应留下缓存文件")
	}
}

// 预压缩响应经过实时压缩层时不能被再压一次。
func TestStaticPrecompressedWithRealtimeLayer(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("layer test\n", 200))
	src := filepath.Join(root, "a.js")
	writeTestFile(t, src, body)

	h := httpcompress.Handler(newPrecompressedHandler(t, root))
	rec := staticRequest(h, http.MethodGet, "/a.js", "br, gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("应返回 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("内容被重复压缩或损坏")
	}
	if _, err := os.Stat(src + ".br"); err != nil {
		t.Fatalf("应生成 .br: %v", err)
	}
}

// HEAD 与 Range 请求不生成缓存。
func TestStaticPrecompressedNoGenerateOnHeadOrRange(t *testing.T) {
	root := t.TempDir()
	src := filepath.Join(root, "a.txt")
	writeTestFile(t, src, []byte(strings.Repeat("head range\n", 200)))
	h := newPrecompressedHandler(t, root)

	if rec := staticRequest(h, http.MethodHead, "/a.txt", "br", ""); rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("HEAD 不应生成缓存: %q", rec.Header().Get("Content-Encoding"))
	}
	if rec := staticRequest(h, http.MethodGet, "/a.txt", "br", "bytes=0-9"); rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("Range 不应生成缓存: %q", rec.Header().Get("Content-Encoding"))
	}
	if _, err := os.Stat(src + ".br"); !os.IsNotExist(err) {
		t.Fatal("HEAD / Range 请求不应留下 .br")
	}
}

// Range 请求按原文件处理，避免压缩内容与 Range 偏移不一致。
func TestStaticPrecompressedRangeFallsBack(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("0123456789abcdef", 100))
	writeTestFile(t, filepath.Join(root, "r.txt"), body)
	writeTestFile(t, filepath.Join(root, "r.txt.br"), brotliBytes(t, body))

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/r.txt", "br", "bytes=0-9")
	if rec.Code != http.StatusPartialContent || rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("Range 应回退原文件: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := rec.Body.String(); got != "0123456789" {
		t.Fatalf("Range 内容 = %q", got)
	}
}

// HEAD 返回预压缩版本的头，不写正文。
func TestStaticPrecompressedHead(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("head body\n", 100))
	br := brotliBytes(t, body)
	writeTestFile(t, filepath.Join(root, "h.txt"), body)
	writeTestFile(t, filepath.Join(root, "h.txt.br"), br)

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodHead, "/h.txt", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("HEAD 应返回 br 头: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(br)) {
		t.Fatalf("Content-Length = %q", got)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD 不应有正文: %q", rec.Body.String())
	}
}

// 目录请求返回 index.html 的预压缩版本。
func TestStaticPrecompressedDirectoryIndex(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("<html><body>index</body></html>", 20))
	br := brotliBytes(t, body)
	writeTestFile(t, filepath.Join(root, "index.html"), body)
	writeTestFile(t, filepath.Join(root, "index.html.br"), br)

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/", "br, gzip", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("目录首页应返回 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("首页内容不符")
	}
}

// CleanURLs 的 .html 与 /index.html 候选同样使用预压缩文件。
func TestStaticPrecompressedCleanURLs(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("<html><body>guide</body></html>", 20))
	br := brotliBytes(t, body)
	writeTestFile(t, filepath.Join(root, "guide.html"), body)
	writeTestFile(t, filepath.Join(root, "guide.html.br"), br)
	writeTestFile(t, filepath.Join(root, "docs", "index.html"), body)
	writeTestFile(t, filepath.Join(root, "docs", "index.html.br"), br)

	h := &siteHandler{}
	handler := h.newStatic(Site{Enable: true, Type: TypeStatic, Root: root, Compress: true, CleanURLs: true})
	for _, p := range []string{"/guide", "/docs"} {
		rec := staticRequest(handler, http.MethodGet, p, "br", "")
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
			t.Fatalf("%s 应返回 br: %d %q", p, rec.Code, rec.Header().Get("Content-Encoding"))
		}
		if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
			t.Fatalf("%s 内容不符", p)
		}
	}
}

// 单页应用回退到 index.html 时同样使用预压缩文件。
func TestStaticPrecompressedSPAFallback(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("<html><body>spa</body></html>", 20))
	br := brotliBytes(t, body)
	writeTestFile(t, filepath.Join(root, "index.html"), body)
	writeTestFile(t, filepath.Join(root, "index.html.br"), br)

	h := &siteHandler{}
	handler := h.newStatic(Site{Enable: true, Type: TypeStatic, Root: root, Compress: true, SPAFallback: true})
	rec := staticRequest(handler, http.MethodGet, "/deep/link", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
		t.Fatalf("SPA 回退应返回 br: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
		t.Fatal("SPA 回退内容不符")
	}
}

// 关闭压缩时不使用预压缩文件。
func TestStaticPrecompressedDisabled(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("no compress\n", 100))
	writeTestFile(t, filepath.Join(root, "a.txt"), body)
	writeTestFile(t, filepath.Join(root, "a.txt.br"), brotliBytes(t, body))

	h := &siteHandler{}
	handler := h.newStatic(Site{Enable: true, Type: TypeStatic, Root: root})
	rec := staticRequest(handler, http.MethodGet, "/a.txt", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("关闭压缩时不应返回预压缩文件: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
}

// 并发请求同一个文件时只生成一次，且不留下临时文件。
func TestStaticPrecompressedConcurrent(t *testing.T) {
	root := t.TempDir()
	body := []byte(strings.Repeat("concurrent compression test\n", 2000))
	src := filepath.Join(root, "big.js")
	writeTestFile(t, src, body)
	h := newPrecompressedHandler(t, root)

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rec := staticRequest(h, http.MethodGet, "/big.js", "br", "")
			if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "br" {
				errs <- "状态或编码不符"
				return
			}
			if got := decode(t, "br", rec.Body.Bytes()); !bytes.Equal(got, body) {
				errs <- "内容不符"
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if _, err := os.Stat(src + ".br"); err != nil {
		t.Fatalf("应生成 .br: %v", err)
	}
	if tmp, _ := filepath.Glob(filepath.Join(root, ".gately-precompress-*")); len(tmp) != 0 {
		t.Fatalf("不应留下临时文件: %v", tmp)
	}
}

// 目录是符号链接且指向站点目录之外时，不把缓存写到站点目录外。
func TestStaticPrecompressedSymlinkDirNotWritten(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 创建符号链接需要额外权限")
	}
	root := t.TempDir()
	outside := t.TempDir()
	body := []byte(strings.Repeat("outside\n", 100))
	writeTestFile(t, filepath.Join(outside, "secret.txt"), body)
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skipf("无法创建符号链接: %v", err)
	}

	rec := staticRequest(newPrecompressedHandler(t, root), http.MethodGet, "/link/secret.txt", "br", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "" {
		t.Fatalf("站点目录外的文件应回退原文件: %d %q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	if _, err := os.Stat(filepath.Join(outside, "secret.txt.br")); !os.IsNotExist(err) {
		t.Fatal("不应把缓存写到站点目录之外")
	}
}
