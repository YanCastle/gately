package observe

import (
	"runtime"
	"time"

	"github.com/wangwanjie/gately/internal/sysstat"
)

// hostSource 采集主机 CPU、内存、磁盘与网卡。每次采集输出一行主机汇总，以及对每个网卡各一行。
type hostSource struct {
	col *sysstat.Collector
}

func newHostSource(dir string) *hostSource { return &hostSource{col: sysstat.New(dir)} }

func (h *hostSource) Name() string { return "host" }

func (h *hostSource) Collect(ts int64) []Sample {
	s := h.col.Snapshot()
	row := Row{"kind": "host", "hostname": s.Hostname, "os": s.OS, "arch": s.Arch, "in_container": s.InContainer}
	if s.Platform != "" {
		row["platform"] = s.Platform
	}
	if s.Kernel != "" {
		row["kernel"] = s.Kernel
	}
	if s.BootTime > 0 {
		row["boot_time"] = s.BootTime
		row["uptime_seconds"] = int64(time.Now().Unix() - s.BootTime)
	}
	row["cpu_cores"] = s.CPU.Cores
	if s.CPU.Model != "" {
		row["cpu_model"] = s.CPU.Model
	}
	if s.CPU.Usage != nil {
		row["cpu_usage"] = *s.CPU.Usage
	}
	if len(s.CPU.Load) > 0 {
		row["load1"] = s.CPU.Load[0]
	}
	if len(s.CPU.Load) > 1 {
		row["load5"] = s.CPU.Load[1]
	}
	if len(s.CPU.Load) > 2 {
		row["load15"] = s.CPU.Load[2]
	}
	if m := s.Memory; m != nil {
		row["mem_total"] = m.Total
		row["mem_used"] = m.Used
		row["mem_available"] = m.Available
		row["swap_total"] = m.SwapTotal
		row["swap_used"] = m.SwapUsed
	}
	if d := s.Disk; d != nil {
		row["disk_path"] = d.Path
		row["disk_total"] = d.Total
		row["disk_used"] = d.Used
		row["disk_free"] = d.Free
	}
	out := []Sample{{Kind: KindHost, Row: row}}
	for _, nic := range s.Interfaces {
		r := Row{"kind": "nic", "iface": nic.Name, "mtu": nic.MTU, "rx_bytes": nic.RxBytes, "tx_bytes": nic.TxBytes,
			"ipv4_count": len(nic.IPv4), "ipv6_count": len(nic.IPv6)}
		if nic.MAC != "" {
			r["mac"] = nic.MAC
		}
		if nic.RxRate != nil {
			r["rx_rate"] = *nic.RxRate
		}
		if nic.TxRate != nil {
			r["tx_rate"] = *nic.TxRate
		}
		out = append(out, Sample{Kind: KindHost, Row: r})
	}
	return out
}

// runtimeSource 采集 Go 运行时与进程自身指标：协程数、堆、GC、常驻内存、文件描述符、CPU。
type runtimeSource struct{}

func (runtimeSource) Name() string { return "runtime" }

func (runtimeSource) Collect(ts int64) []Sample {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	row := Row{
		"kind":              "runtime",
		"goroutines":        runtime.NumGoroutine(),
		"heap_alloc":        m.HeapAlloc,
		"heap_sys":          m.HeapSys,
		"heap_inuse":        m.HeapInuse,
		"heap_objects":      m.HeapObjects,
		"stack_inuse":       m.StackInuse,
		"sys":               m.Sys,
		"total_alloc":       m.TotalAlloc,
		"num_gc":            m.NumGC,
		"num_forced_gc":     m.NumForcedGC,
		"gc_cpu_fraction":   m.GCCPUFraction,
		"gc_pause_total_ns": m.PauseTotalNs,
		"gc_next":           m.NextGC,
	}
	if m.NumGC > 0 {
		row["gc_pause_last_ns"] = m.PauseNs[(m.NumGC+255)%256]
	}
	return []Sample{{Kind: KindRuntime, Row: row}}
}
