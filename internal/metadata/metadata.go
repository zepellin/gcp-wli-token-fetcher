package metadata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// maxResponseSize bounds the memory used for a metadata server response. It is
// far larger than any identity token.
const maxResponseSize = 1 << 20

// GSA identifies the Google Service Account to fetch identity tokens for.
type GSA struct {
	Name     string // Name of the GSA (Google Service Account)
	Audience string // Audience for the GSA token
	Scope    string // Optional scope for the GSA token, omitted from the request when empty
}

var client = newClient()

// newClient returns an HTTP client that ignores HTTP_PROXY. The metadata server
// is local to the node, and a proxy would see the token in clear text.
func newClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

// RefreshToken ensures the token file contains a token for g.Audience that
// stays valid for at least renewThreshold. It fetches a new token from the
// metadata server when the existing one is missing, unparseable, issued for
// another audience, or expiring soon, and writes it atomically so readers never
// observe a partial token. On error the existing file is left untouched.
func (g *GSA) RefreshToken(ctx context.Context, tokenFile, metadataServerURL string, renewThreshold time.Duration) error {
	if existing, err := os.ReadFile(tokenFile); err == nil { // #nosec G304 -- the operator chooses the path
		expIn, err := tokenExpiresIn(string(existing))
		switch {
		case err != nil:
			slog.Warn("could not parse existing token, renewing", "error", err)
		case !hasAudience(string(existing), g.Audience):
			slog.Info("existing token is for another audience, renewing", "audience", g.Audience)
		case expIn > renewThreshold:
			slog.Debug("token still valid, skipping renewal", "expiresIn", expIn.String(), "threshold", renewThreshold.String())
			return nil
		default:
			slog.Info("token expiring soon, renewing", "expiresIn", expIn.String(), "threshold", renewThreshold.String())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("reading token file: %w", err)
	}

	token, err := g.token(ctx, metadataServerURL)
	if err != nil {
		return err
	}
	expIn, err := tokenExpiresIn(string(token))
	if err != nil {
		return fmt.Errorf("metadata server response is not a usable token: %w", err)
	}

	if err := writeFileAtomic(tokenFile, token); err != nil {
		return err
	}
	slog.Info("token renewed", "gsa", g.Name, "file", tokenFile, "expiresIn", expIn.String())
	return nil
}

// CheckToken returns nil if tokenFile holds a JWT that has not yet expired.
func CheckToken(tokenFile string) error {
	data, err := os.ReadFile(tokenFile) // #nosec G304 -- the operator chooses the path
	if err != nil {
		return fmt.Errorf("reading token file: %w", err)
	}
	expIn, err := tokenExpiresIn(string(data))
	if err != nil {
		return err
	}
	if expIn <= 0 {
		return fmt.Errorf("token expired %s ago", (-expIn).Round(time.Second))
	}
	return nil
}

// CheckWritable returns an error if a token cannot be written to tokenFile. An
// existing token is left untouched.
func CheckWritable(tokenFile string) error {
	if info, err := os.Stat(tokenFile); err == nil && info.IsDir() {
		return fmt.Errorf("%s is a directory", tokenFile)
	}
	tmp, err := createTemp(tokenFile)
	if err != nil {
		return err
	}
	return errors.Join(tmp.Close(), os.Remove(tmp.Name()))
}

// token fetches an identity token for the service account from the metadata
// server.
func (g *GSA) token(ctx context.Context, metadataServerURL string) ([]byte, error) {
	query := url.Values{"audience": {g.Audience}}
	if g.Scope != "" {
		query.Set("scope", g.Scope)
	}
	requestURL := fmt.Sprintf("%s/computeMetadata/v1/instance/service-accounts/%s/identity?%s",
		metadataServerURL, url.PathEscape(g.Name), query.Encode())
	slog.Debug("requesting token from metadata server", "gsa", g.Name, "url", requestURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Metadata-Flavor", "Google")

	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("metadata server request failed: %w", err)
	}
	defer res.Body.Close()

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading metadata server response: %w", err)
	}
	if len(body) > maxResponseSize {
		return nil, fmt.Errorf("metadata server response exceeds %d bytes", maxResponseSize)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata server returned status %d: %s", res.StatusCode, body)
	}
	return body, nil
}

// tokenExpiresIn returns the remaining time until the JWT expires. The token
// signature is not verified; only the exp claim is inspected.
func tokenExpiresIn(token string) (time.Duration, error) {
	claims, err := parseClaims(token)
	if err != nil {
		return 0, err
	}
	exp, err := claims.GetExpirationTime()
	if err != nil {
		return 0, fmt.Errorf("reading exp claim: %w", err)
	}
	if exp == nil {
		return 0, errors.New("token has no exp claim")
	}
	return time.Until(exp.Time), nil
}

// hasAudience reports whether the JWT was issued for audience.
func hasAudience(token, audience string) bool {
	claims, err := parseClaims(token)
	if err != nil {
		return false
	}
	aud, err := claims.GetAudience()
	return err == nil && slices.Contains(aud, audience)
}

// parseClaims decodes the claims of a JWT without verifying its signature.
func parseClaims(token string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return nil, fmt.Errorf("parsing token: %w", err)
	}
	return claims, nil
}

// writeFileAtomic writes data to path via a temp file and rename, creating
// parent directories as needed. The file is world-readable (0644) because
// the token is typically consumed by another container running as a
// different user.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := createTemp(path)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())

	if err := writeAndClose(tmp, data); err != nil {
		return fmt.Errorf("writing token file: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replacing token file: %w", err)
	}
	return nil
}

// createTemp creates a temp file next to path, and the parent directories as
// needed.
func createTemp(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- readable by other containers, see writeFileAtomic
		return nil, fmt.Errorf("creating token directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp token file: %w", err)
	}
	return tmp, nil
}

func writeAndClose(f *os.File, data []byte) error {
	if err := f.Chmod(0o644); err != nil { // #nosec G302 -- readable by other containers, see writeFileAtomic
		return errors.Join(err, f.Close())
	}
	_, err := f.Write(data)
	return errors.Join(err, f.Close())
}
