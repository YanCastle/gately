//go:build !no_firewall

package registry

import (
	"github.com/wangwanjie/gately/internal/module"
	"github.com/wangwanjie/gately/internal/modules/firewall"
)

func init() {
	register(part{id: firewall.ID, order: order(firewall.ID), create: func(*wiring) module.Module { return firewall.New() }})
}
