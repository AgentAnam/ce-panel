package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var start = time.Now()

func SystemStats() Record {
	s := Record{"cpus": runtime.NumCPU(), "panel_uptime_sec": int(time.Since(start).Seconds())}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && (f[0] == "MemTotal:" || f[0] == "MemAvailable:") {
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				s[strings.TrimSuffix(strings.ToLower(f[0]), ":")+"_mb"] = kb / 1024
			}
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			s["system_uptime_sec"], _ = strconv.ParseFloat(f[0], 64)
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		s["loadavg"] = strings.Join(strings.Fields(string(b))[:3], " ")
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		s["disk_total_gb"] = st.Blocks * uint64(st.Bsize) / 1e9
		s["disk_free_gb"] = st.Bavail * uint64(st.Bsize) / 1e9
	}
	// Panel own RSS for 150MB budget check
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "VmRSS:") {
				f := strings.Fields(l)
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				s["panel_rss_mb"] = kb / 1024
			}
		}
	}
	return s
}
