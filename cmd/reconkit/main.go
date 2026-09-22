package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reconkit/internal/fingerprint"
)

type ScanResult struct {
	Host      string                `json:"host"`
	OpenPorts []int                 `json:"open_ports"`
	Services  []fingerprint.Service `json:"services,omitempty"`
}

func main() {
	// Defaults (used for profile comparisons)
	const (
		defTimeout      = 500 * time.Millisecond
		defWorkers      = 200
		defOnlyLive     = true
		defProbePorts   = "80,443,22,445,3389,53"
		defProbeTimeout = 150 * time.Millisecond
		defRate         = 0
	)

	var (
		targets string
		ports   string
		topN    int

		timeout time.Duration
		workers int
		rate    int

		onlyLive     bool
		probePorts   string
		probeTimeout time.Duration

		jsonOut  string
		jsonlOut string
		outDir   string

		showEmpty bool
		profile   string
	)

	flag.StringVar(&targets, "targets", "", `Targets: "192.168.1.10" or "192.168.1.0/24" or "host1,host2"`)
	flag.StringVar(&ports, "ports", "22,80,443,3389,445,8080", `Ports: "80,443" or "1-1024"`)
	flag.IntVar(&topN, "top", 0, "Scan top N common ports (e.g. 100, 1000). Overrides -ports when >0")

	flag.DurationVar(&timeout, "timeout", defTimeout, "Dial timeout per port (e.g. 300ms, 1s)")
	flag.IntVar(&workers, "workers", defWorkers, "Concurrent workers")
	flag.IntVar(&rate, "rate", defRate, "Rate limit ports/sec per host (0 = unlimited)")

	flag.BoolVar(&onlyLive, "only-live", defOnlyLive, "Only scan hosts that appear alive (recommended for CIDR)")
	flag.StringVar(&probePorts, "probe-ports", defProbePorts, "Ports used to check if a host is alive")
	flag.DurationVar(&probeTimeout, "probe-timeout", defProbeTimeout, "Timeout per probe dial")

	flag.StringVar(&jsonOut, "json", "", "Write JSON array results to file (optional)")
	flag.StringVar(&jsonlOut, "jsonl", "", `Write JSONL (one object per line) to file. Use "-" for stdout`)
	flag.StringVar(&outDir, "out-dir", "", "Write per-host JSON files into this directory (optional)")

	flag.BoolVar(&showEmpty, "show-empty", false, "Print hosts even when no open ports are found")
	flag.StringVar(&profile, "profile", "", "Profile: lan | fast | deep (overrides defaults unless you set custom flags)")

	flag.Parse()

	if strings.TrimSpace(targets) == "" {
		fmt.Println("Missing -targets. Example: reconkit -targets 192.168.1.0/24 -top 100")
		os.Exit(2)
	}

	applyProfile(profile, &timeout, &workers, &onlyLive, &probeTimeout, &topN, &rate)

	portList, err := parsePorts(ports)
	if err != nil {
		fmt.Printf("Invalid -ports: %v\n", err)
		os.Exit(2)
	}
	if topN > 0 {
		portList = topPorts(topN)
	}

	probeList, err := parsePorts(probePorts)
	if err != nil {
		fmt.Printf("Invalid -probe-ports: %v\n", err)
		os.Exit(2)
	}

	hostList, err := expandTargets(targets)
	if err != nil {
		fmt.Printf("Invalid -targets: %v\n", err)
		os.Exit(2)
	}

	if outDir != "" {
		if err := os.MkdirAll(outDir, 0755); err != nil {
			fmt.Printf("Failed to create out dir: %v\n", err)
			os.Exit(1)
		}
	}

	results := make([]ScanResult, 0, len(hostList))

	var jsonlWriter *bufio.Writer
	var jsonlFile *os.File
	if jsonlOut != "" && jsonlOut != "-" {
		f, err := os.Create(jsonlOut)
		if err != nil {
			fmt.Printf("Failed creating jsonl file: %v\n", err)
			os.Exit(1)
		}
		jsonlFile = f
		jsonlWriter = bufio.NewWriter(f)
	}
	if jsonlOut == "-" {
		jsonlWriter = bufio.NewWriter(os.Stdout)
	}

	for _, host := range hostList {
		if onlyLive {
			if !isAlive(host, probeList, probeTimeout) {
				continue
			}
		}

		open := scanHost(host, portList, timeout, workers, rate)

		if len(open) == 0 && !showEmpty {
			continue
		}

		services := []fingerprint.Service{}
		if len(open) > 0 {
			services = fingerprint.Fingerprint(host, open, timeout)
		}

		res := ScanResult{Host: host, OpenPorts: open, Services: services}
		results = append(results, res)

		// Print
		fmt.Printf("\nHost: %s\n", host)
		fmt.Printf("Open: %v\n", open)
		if len(services) > 0 {
			fmt.Println("Services:")
			for _, sv := range services {
				fmt.Printf("  %d (%s) -> %s\n", sv.Port, sv.Kind, sv.Detail)
				if sv.TLS != nil && len(sv.TLS.WeakCiphers) > 0 {
					for _, w := range sv.TLS.WeakCiphers {
						fmt.Printf("    weak cipher: %s (%s)\n", w.Name, w.Reason)
					}
				}
			}
		}

		// Per-host JSON file
		if outDir != "" {
			name := safeFilename(host) + ".json"
			_ = writeJSON(filepath.Join(outDir, name), res)
		}

		// JSONL
		if jsonlWriter != nil {
			b, _ := json.Marshal(res)
			_, _ = jsonlWriter.Write(b)
			_, _ = jsonlWriter.WriteString("\n")
			_ = jsonlWriter.Flush()
		}
	}

	if jsonlFile != nil {
		_ = jsonlWriter.Flush()
		_ = jsonlFile.Close()
	}

	if jsonOut != "" {
		if err := writeJSON(jsonOut, results); err != nil {
			fmt.Printf("Failed writing JSON: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nSaved JSON -> %s\n", jsonOut)
	}
}

func applyProfile(profile string, timeout *time.Duration, workers *int, onlyLive *bool, probeTimeout *time.Duration, topN *int, rate *int) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "":
		return
	case "fast":
		*timeout = 200 * time.Millisecond
		*probeTimeout = 120 * time.Millisecond
		*workers = 500
		*onlyLive = true
		if *topN == 0 {
			*topN = 100
		}
		if *rate == 0 {
			*rate = 0
		}
	case "lan":
		*timeout = 300 * time.Millisecond
		*probeTimeout = 150 * time.Millisecond
		*workers = 300
		*onlyLive = true
		if *topN == 0 {
			*topN = 100
		}
		if *rate == 0 {
			*rate = 0
		}
	case "deep":
		*timeout = 700 * time.Millisecond
		*probeTimeout = 250 * time.Millisecond
		*workers = 250
		*onlyLive = true
		if *topN == 0 {
			*topN = 1000
		}
		if *rate == 0 {
			*rate = 200
		}
	default:
		// unknown profile -> do nothing
	}
}

func scanHost(host string, ports []int, timeout time.Duration, workers int, rate int) []int {
	type job struct{ port int }
	jobs := make(chan job)
	found := make(chan int, len(ports))

	workerFn := func() {
		for j := range jobs {
			if isOpen(host, j.port, timeout) {
				found <- j.port
			}
		}
	}

	for i := 0; i < workers; i++ {
		go workerFn()
	}

	go func() {
		var tick <-chan time.Time
		var ticker *time.Ticker
		if rate > 0 {
			interval := time.Second / time.Duration(rate)
			if interval < time.Millisecond {
				interval = time.Millisecond
			}
			ticker = time.NewTicker(interval)
			tick = ticker.C
		}
		for _, p := range ports {
			if tick != nil {
				<-tick
			}
			jobs <- job{port: p}
		}
		if ticker != nil {
			ticker.Stop()
		}
		close(jobs)
	}()

	deadline := time.After(time.Duration(len(ports))*timeout + 2*time.Second)

	open := []int{}
	seen := 0

	for {
		select {
		case p := <-found:
			open = append(open, p)
			seen++
			if seen == len(ports) {
				sort.Ints(open)
				return uniq(open)
			}
		case <-deadline:
			sort.Ints(open)
			return uniq(open)
		default:
			if seen == len(ports) {
				sort.Ints(open)
				return uniq(open)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func isOpen(host string, port int, timeout time.Duration) bool {
	addr := fmt.Sprintf("%s:%d", host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func isAlive(host string, probePorts []int, timeout time.Duration) bool {
	for _, p := range probePorts {
		addr := fmt.Sprintf("%s:%d", host, p)
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err == nil {
			_ = conn.Close()
			return true
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "no route to host") || strings.Contains(msg, "network is unreachable") {
			continue
		}
		return true
	}
	return false
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0644)
}

func parsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("empty ports")
	}
	if strings.Contains(s, "-") {
		parts := strings.Split(s, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("bad range")
		}
		var a, b int
		_, err := fmt.Sscanf(parts[0], "%d", &a)
		if err != nil {
			return nil, fmt.Errorf("bad start")
		}
		_, err = fmt.Sscanf(parts[1], "%d", &b)
		if err != nil {
			return nil, fmt.Errorf("bad end")
		}
		if a <= 0 || b <= 0 || a > b || b > 65535 {
			return nil, fmt.Errorf("range must be 1-65535 and start<=end")
		}
		out := make([]int, 0, b-a+1)
		for p := a; p <= b; p++ {
			out = append(out, p)
		}
		return out, nil
	}

	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var v int
		_, err := fmt.Sscanf(p, "%d", &v)
		if err != nil || v <= 0 || v > 65535 {
			return nil, fmt.Errorf("bad port: %q", p)
		}
		out = append(out, v)
	}
	sort.Ints(out)
	return uniq(out), nil
}

func uniq(in []int) []int {
	if len(in) == 0 {
		return in
	}
	out := []int{in[0]}
	for i := 1; i < len(in); i++ {
		if in[i] != in[i-1] {
			out = append(out, in[i])
		}
	}
	return out
}

func expandTargets(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)

	if strings.Contains(raw, ",") {
		parts := strings.Split(raw, ",")
		out := []string{}
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			out = append(out, p)
		}
		return out, nil
	}

	if strings.Contains(raw, "/") {
		_, ipnet, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, err
		}
		ips := []string{}
		for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
			ipCopy := make(net.IP, len(ip))
			copy(ipCopy, ip)
			ips = append(ips, ipCopy.String())
		}
		if len(ips) >= 2 && strings.Count(ips[0], ".") == 3 {
			ips = ips[1 : len(ips)-1]
		}
		return ips, nil
	}

	return []string{raw}, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

func safeFilename(s string) string {
	s = strings.ReplaceAll(s, ":", "_")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	return s
}

// Small built-in "top ports" list (use -top N).
func topPorts(n int) []int {
	common := []int{
		21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 82, 83, 84, 88,
		110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 389,
		443, 445, 465, 500, 587, 631, 636, 873, 993, 995,
		1433, 1521, 2049, 2375, 2376, 3306, 3389, 4000, 4444,
		5000, 5432, 5672, 5900, 5985, 5986, 6379, 6443,
		7000, 8000, 8001, 8080, 8081, 8443, 8888, 9000, 9090,
		9200, 9300, 10000, 11211, 27017,
	}
	if n <= 0 || n >= len(common) {
		return common
	}
	return common[:n]
}
