package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	var cfg Config
	var input string
	var transports string

	flag.StringVar(&input, "input", "", "input file with one IPv6 target per line, or - for stdin")
	flag.IntVar(&cfg.Port, "port", 5060, "default remote port")
	flag.StringVar(&cfg.Method, "method", "OPTIONS", "SIP method to send (OPTIONS or REGISTER are typical)")
	flag.StringVar(&transports, "transports", "UDP", "comma-separated transports to probe: UDP,TCP,TLS")
	flag.IntVar(&cfg.Workers, "workers", 512, "number of concurrent UDP workers")
	flag.DurationVar(&cfg.Timeout, "timeout", 1500*time.Millisecond, "per-attempt timeout")
	flag.IntVar(&cfg.Retries, "retries", 1, "retry count per target")
	flag.StringVar(&cfg.LocalIP, "local-ip", "", "local IPv6 address to place into Via/Contact headers")
	flag.StringVar(&cfg.UA, "ua", "sipscan6-go", "User-Agent header")
	flag.StringVar(&cfg.FromUser, "from-user", "100", "From user")
	flag.StringVar(&cfg.ToUser, "to-user", "100", "To user")
	flag.BoolVar(&cfg.TLSInsecure, "tls-insecure", true, "skip TLS certificate verification (recommended for IP-based scanning)")
	flag.StringVar(&cfg.TLSServerName, "tls-server-name", "", "optional TLS ServerName / SNI override")
	flag.BoolVar(&cfg.JSON, "json", false, "write JSONL instead of tab-separated text")
	flag.Parse()

	if input == "" && flag.NArg() > 0 {
		input = flag.Arg(0)
	}
	if input == "" {
		fmt.Fprintln(os.Stderr, "usage: sipscan6-go -input targets.txt [options]")
		flag.PrintDefaults()
		os.Exit(2)
	}

	parsedTransports, err := parseTransports(transports)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -transports: %v\n", err)
		os.Exit(2)
	}
	cfg.Transports = parsedTransports

	r, err := openInput(input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open input: %v\n", err)
		os.Exit(1)
	}
	defer r.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx, cfg, r, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}
