package bastion

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

// serverKeyFile 是 SSH 服务端主机私钥在配置目录中的文件名。
const serverKeyFile = "bastion_host_ed25519"

// loadOrCreateServerKey 读取或生成堡垒机自身的 SSH 主机密钥。客户端首次连接时据此确认服务器身份。
func loadOrCreateServerKey(dir string) (ssh.Signer, error) {
	path := filepath.Join(dir, serverKeyFile)
	raw, err := os.ReadFile(path)
	if err == nil {
		signer, parseErr := ssh.ParsePrivateKey(raw)
		if parseErr != nil {
			return nil, fmt.Errorf("解析 SSH 主机密钥 %s 失败: %w", path, parseErr)
		}
		return signer, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("读取 SSH 主机密钥 %s 失败: %w", path, err)
	}
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成 SSH 主机密钥失败: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("编码 SSH 主机密钥失败: %w", err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err = os.WriteFile(path, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("写入 SSH 主机密钥 %s 失败: %w", path, err)
	}
	signer, err := ssh.ParsePrivateKey(encoded)
	if err != nil {
		return nil, fmt.Errorf("解析新生成的 SSH 主机密钥失败: %w", err)
	}
	return signer, nil
}
