package bastion

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

const dialTimeout = 15 * time.Second

// dialHost 建立到后端主机的 SSH 连接，并校验/记录主机密钥指纹。
func (m *Module) dialHost(ctx context.Context, host *Host) (*ssh.Client, error) {
	var methods []ssh.AuthMethod
	switch host.AuthType {
	case "key":
		signer, err := parsePrivateKey(host.PrivateKey, host.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("解析后端私钥失败: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	default:
		if host.Password != "" {
			methods = append(methods, ssh.Password(host.Password))
		}
	}
	if len(methods) == 0 {
		return nil, errors.New("后端主机没有可用凭据")
	}
	config := &ssh.ClientConfig{
		User:            host.Account,
		Auth:            methods,
		HostKeyCallback: m.hostKeyCallback(host),
		Timeout:         dialTimeout,
	}
	type dialResult struct {
		client *ssh.Client
		err    error
	}
	done := make(chan dialResult, 1)
	go func() {
		client, err := ssh.Dial("tcp", hostAddr(host), config)
		done <- dialResult{client: client, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			if res := <-done; res.client != nil {
				_ = res.client.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("连接后端主机 %s 失败: %w", host.Name, res.err)
		}
		return res.client, nil
	}
}

func (m *Module) hostKeyCallback(host *Host) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if host.HostKey != "" {
			if host.HostKey != fingerprint {
				return fmt.Errorf("主机 %s 的 SSH 指纹不匹配：期望 %s，实际 %s", host.Name, host.HostKey, fingerprint)
			}
			return nil
		}
		if m.currentHostKeyPolicy() == "strict" {
			return fmt.Errorf("主机 %s 未固定 SSH 指纹，严格模式下拒绝连接", host.Name)
		}
		m.rememberHostKey(host.Key, fingerprint)
		return nil
	}
}

func (m *Module) currentHostKeyPolicy() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg.Settings.HostKeyPolicy
}

func (m *Module) rememberHostKey(key, fingerprint string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Hosts {
		if m.cfg.Hosts[i].Key == key && m.cfg.Hosts[i].HostKey == "" {
			m.cfg.Hosts[i].HostKey = fingerprint
			if err := m.saveLocked(); err != nil {
				m.logs.Logger("").Warnf("记录主机 %s 的 SSH 指纹失败: %v", m.cfg.Hosts[i].Name, err)
				return
			}
			m.logs.Logger("").Infof("首次连接主机 %s，记录 SSH 指纹 %s", m.cfg.Hosts[i].Name, fingerprint)
			return
		}
	}
}
