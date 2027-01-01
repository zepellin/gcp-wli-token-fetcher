package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const metadataURL = "http://metadata.google.internal"

func TestNewConfig(t *testing.T) {
	valid := func() (config, error) {
		return newConfig("/tmp/token", "gsa@example.iam.gserviceaccount.com", "aud", "scope", metadataURL, "1m", "30m")
	}

	t.Run("valid", func(t *testing.T) {
		cfg, err := valid()
		if err != nil {
			t.Fatalf("newConfig() returned an error: %v", err)
		}
		if cfg.interval != time.Minute {
			t.Errorf("interval = %s, want 1m", cfg.interval)
		}
		if cfg.renewThreshold != 30*time.Minute {
			t.Errorf("renewThreshold = %s, want 30m", cfg.renewThreshold)
		}
	})

	t.Run("scope is optional", func(t *testing.T) {
		if _, err := newConfig("/tmp/token", "gsa", "aud", "", metadataURL, "1m", "30m"); err != nil {
			t.Errorf("newConfig() returned an error for an empty scope: %v", err)
		}
	})

	t.Run("missing required arguments", func(t *testing.T) {
		_, err := newConfig("", "", "aud", "scope", metadataURL, "1m", "30m")
		if err == nil {
			t.Fatal("newConfig() did not return an error for missing arguments")
		}
		if want := "mandatory arguments missing: -file, -gsaname"; err.Error() != want {
			t.Errorf("newConfig() error = %q, want %q", err, want)
		}
	})

	t.Run("invalid interval", func(t *testing.T) {
		if _, err := newConfig("/tmp/token", "gsa", "aud", "scope", metadataURL, "* * * * *", "30m"); err == nil {
			t.Error("newConfig() did not return an error for a non-duration interval")
		}
		if _, err := newConfig("/tmp/token", "gsa", "aud", "scope", metadataURL, "-1m", "30m"); err == nil {
			t.Error("newConfig() did not return an error for a negative interval")
		}
	})

	t.Run("invalid renewthreshold", func(t *testing.T) {
		if _, err := newConfig("/tmp/token", "gsa", "aud", "scope", metadataURL, "1m", "soon"); err == nil {
			t.Error("newConfig() did not return an error for a non-duration renewthreshold")
		}
		if _, err := newConfig("/tmp/token", "gsa", "aud", "scope", metadataURL, "1m", "-5m"); err == nil {
			t.Error("newConfig() did not return an error for a negative renewthreshold")
		}
	})

	t.Run("invalid metadataserverurl", func(t *testing.T) {
		for _, url := range []string{"", "metadata.google.internal", "metadata.google.internal:80", "ftp://metadata", "http://"} {
			if _, err := newConfig("/tmp/token", "gsa", "aud", "scope", url, "1m", "30m"); err == nil {
				t.Errorf("newConfig() did not return an error for metadataserverurl %q", url)
			}
		}
	})

	t.Run("metadataserverurl trailing slash", func(t *testing.T) {
		cfg, err := newConfig("/tmp/token", "gsa", "aud", "scope", metadataURL+"/", "1m", "30m")
		if err != nil {
			t.Fatalf("newConfig() returned an error: %v", err)
		}
		if cfg.metadataServerURL != metadataURL {
			t.Errorf("metadataServerURL = %q, want %q", cfg.metadataServerURL, metadataURL)
		}
	})
}

func TestRun(t *testing.T) {
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"aud": "aud",
		"exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(token))
	}))
	t.Cleanup(ts.Close)

	tokenFile := filepath.Join(t.TempDir(), "token")
	cfg, err := newConfig(tokenFile, "gsa", "aud", "", ts.URL, "1h", "30m")
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		run(ctx, cfg)
		close(stopped)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for err := checkToken(tokenFile); err != nil; err = checkToken(tokenFile) {
		if time.Now().After(deadline) {
			t.Fatalf("run() did not write a token: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("run() did not return after its context was cancelled")
	}
}

func TestCheckTokenRequiresFile(t *testing.T) {
	err := checkToken("")
	if err == nil || !strings.Contains(err.Error(), "-file") {
		t.Errorf("checkToken(\"\") = %v, want an error mentioning -file", err)
	}
}

func TestNewLogger(t *testing.T) {
	testCases := []struct {
		level   string
		enabled slog.Level
	}{
		{"DEBUG", slog.LevelDebug},
		{"debug", slog.LevelDebug},
		{"INFO", slog.LevelInfo},
		{"WARN", slog.LevelWarn},
		{"error", slog.LevelError},
		{"", slog.LevelInfo},
		{"UNKNOWN", slog.LevelInfo},
	}

	for _, tc := range testCases {
		t.Run("level "+tc.level, func(t *testing.T) {
			logger := newLogger(tc.level)
			if !logger.Enabled(t.Context(), tc.enabled) {
				t.Errorf("newLogger(%q) should log at %s", tc.level, tc.enabled)
			}
			if logger.Enabled(t.Context(), tc.enabled-1) {
				t.Errorf("newLogger(%q) should not log below %s", tc.level, tc.enabled)
			}
		})
	}
}

func TestGetEnv(t *testing.T) {
	t.Setenv("EXISTING_KEY", "existing_value")
	if got := getEnv("EXISTING_KEY", "fallback"); got != "existing_value" {
		t.Errorf("getEnv(EXISTING_KEY) = %s, want existing_value", got)
	}
	if got := getEnv("NON_EXISTING_KEY", "fallback"); got != "fallback" {
		t.Errorf("getEnv(NON_EXISTING_KEY) = %s, want fallback", got)
	}
}
