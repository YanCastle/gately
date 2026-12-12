//go:build !no_bastion

package registry

import (
	"github.com/wangwanjie/gately/internal/module"
	"github.com/wangwanjie/gately/internal/modules/bastion"
)

func init() {
	register(part{id: bastion.ID, order: order(bastion.ID), create: func(*wiring) module.Module { return bastion.New() }})
}
