//go:build !no_proxy

package registry

import (
	"github.com/wangwanjie/gately/internal/module"
	"github.com/wangwanjie/gately/internal/modules/proxy"
)

func init() {
	register(part{id: proxy.ID, order: order(proxy.ID), create: func(*wiring) module.Module { return proxy.New() }})
}
