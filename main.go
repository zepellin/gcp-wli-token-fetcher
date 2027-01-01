package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gcp-wli-token-fetcher/internal/metadata"
)

// Version information set by ldflags during build.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// initialRetryDelay is the wait after a first failed refresh. It doubles with
// every consecutive failure, up to the renew interval.
const initialRetryDelay = time.Second

type config struct {
	tokenFile         string
	gsaName           string
	audience          string
	scope             string
	metadataServerURL string
	interval          time.Duration
	renewThreshold    time.Duration
}

func main() {
	showVersion := flag.Bool("version", false, "Display version information")
	check := flag.Bool("check", false, "Exit 0 if the token file holds an unexpired token, 1 otherwise. Only -file is required. Intended for use as an exec startupProbe")
	tokenFile := flag.String("file", os.Getenv("TOKEN_FILE"), "File path for a token file. Example /data/oidc/token. (Required). Envar TOKEN_FILE")
	gsaName := flag.String("gsaname", os.Getenv("GSA_NAME"), "Google Service account email. Example name@myproject.iam.gserviceaccount.com. (Required). Envar GSA_NAME")
	audience := flag.String("audience", os.Getenv("TOKEN_AUDIENCE"), "Service account identity audience. Example AzureADTokenExchange. (Required). Envar TOKEN_AUDIENCE")
	scope := flag.String("scope", os.Getenv("TOKEN_SCOPE"), "Service account identity scope. Example user_impersonation. Omitted from the request when empty. Envar TOKEN_SCOPE")
	interval := flag.String("interval", getEnv("RENEW_INTERVAL", "1m"), "How often to check the token for renewal. Default \"1m\". Envar RENEW_INTERVAL")
	renewThreshold := flag.String("renewthreshold", getEnv("TOKEN_RENEW_THRESHOLD", "30m"), "Token TTL threshold. The token will be renewed if below this value. Default \"30m\". Envar TOKEN_RENEW_THRESHOLD")
	metadataServerURL := flag.String("metadataserverurl", getEnv("METADATA_SERVER_URL", "http://metadata.google.internal"), "Metadata server URL. Default \"http://metadata.google.internal\". Envar METADATA_SERVER_URL")
	flag.Parse()

	// Parsing stops at the first argument that is not a flag, so all flags after
	// it would be ignored, and "check" without the dash would start a fetcher.
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument: %q\n", flag.Arg(0))
		flag.Usage()
		os.Exit(2) // like the flag package for an unknown flag
	}

	if *showVersion {
		fmt.Printf("Version: %s\nCommit: %s\nBuild Date: %s\n", version, commit, date)
		return
	}

	if *check {
		if err := checkToken(*tokenFile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	slog.SetDefault(newLogger(os.Getenv("LOG_LEVEL")))

	cfg, err := newConfig(*tokenFile, *gsaName, *audience, *scope, *metadataServerURL, *interval, *renewThreshold)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n\nUsage:\n", err)
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Without this check, the problem would stay hidden while an existing token
	// is valid, and the workload would fail when that token expires.
	if err := metadata.CheckWritable(cfg.tokenFile); err != nil {
		slog.Error("token file is not writable", "file", cfg.tokenFile, "uid", os.Getuid(), "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	run(ctx, cfg)
}

// newConfig validates the raw flag values, so that a typo stops the process at
// startup instead of failing on every refresh.
func newConfig(tokenFile, gsaName, audience, scope, metadataServerURL, interval, renewThreshold string) (config, error) {
	var missing []string
	for _, arg := range []struct{ name, value string }{
		{"-file", tokenFile},
		{"-gsaname", gsaName},
		{"-audience", audience},
	} {
		if arg.value == "" {
			missing = append(missing, arg.name)
		}
	}
	if len(missing) > 0 {
		return config{}, fmt.Errorf("mandatory arguments missing: %s", strings.Join(missing, ", "))
	}

	parsedInterval, err := time.ParseDuration(interval)
	if err != nil {
		return config{}, fmt.Errorf("invalid interval %q: %w", interval, err)
	}
	if parsedInterval <= 0 {
		return config{}, fmt.Errorf("interval must be positive, got %q", interval)
	}

	parsedThreshold, err := time.ParseDuration(renewThreshold)
	if err != nil {
		return config{}, fmt.Errorf("invalid renewthreshold %q: %w", renewThreshold, err)
	}
	if parsedThreshold < 0 {
		return config{}, fmt.Errorf("renewthreshold must not be negative, got %q", renewThreshold)
	}

	serverURL, err := url.Parse(metadataServerURL)
	if err != nil || serverURL.Host == "" || (serverURL.Scheme != "http" && serverURL.Scheme != "https") {
		return config{}, fmt.Errorf("metadataserverurl must look like http://host, got %q", metadataServerURL)
	}

	return config{
		tokenFile:         tokenFile,
		gsaName:           gsaName,
		audience:          audience,
		scope:             scope,
		metadataServerURL: strings.TrimRight(metadataServerURL, "/"),
		interval:          parsedInterval,
		renewThreshold:    parsedThreshold,
	}, nil
}

// checkToken reports whether tokenFile holds an unexpired token.
func checkToken(tokenFile string) error {
	if tokenFile == "" {
		return errors.New("mandatory arguments missing: -file")
	}
	return metadata.CheckToken(tokenFile)
}

// run keeps the token file fresh until ctx is cancelled.
func run(ctx context.Context, cfg config) {
	gsa := metadata.GSA{
		Name:     cfg.gsaName,
		Audience: cfg.audience,
		Scope:    cfg.scope,
	}

	poll(ctx, cfg.interval, func() error {
		return gsa.RefreshToken(ctx, cfg.tokenFile, cfg.metadataServerURL, cfg.renewThreshold)
	})
	slog.Info("shutting down")
}

// poll calls refresh immediately and then on every interval until ctx is
// cancelled. Failures are retried sooner, with exponential backoff: the GKE
// metadata server can take a few seconds to accept requests from a new Pod, and
// waiting a full interval would needlessly delay the workload.
func poll(ctx context.Context, interval time.Duration, refresh func() error) {
	retryDelay := initialRetryDelay
	for {
		wait := interval
		if err := refresh(); err == nil {
			retryDelay = initialRetryDelay
		} else if ctx.Err() == nil { // a request aborted by the shutdown is not a failure
			wait = min(retryDelay, interval)
			retryDelay = 2 * wait
			slog.Error("token refresh failed", "error", err, "retryIn", wait.String())
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// newLogger builds a JSON logger at the given level ("DEBUG", "INFO", "WARN",
// "ERROR", case-insensitive). Unknown or empty values fall back to INFO.
func newLogger(level string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: l}))
}

// getEnv returns the value of the environment variable key, or fallback if it
// is unset.
func getEnv(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok {
		return value
	}
	return fallback
}
