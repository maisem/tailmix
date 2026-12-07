// Package update installs paired tailmix releases published by GoReleaser.
// The tailmix.net update server decides which release each installation runs.
package update

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
	"tailscale.com/hostinfo"
	"tailscale.com/tailcfg"
)

const (
	// defaultServerURL is the tailmix.net endpoint that names the release each
	// installation should run.
	defaultServerURL = "https://tailmix.net/api/update"
	// defaultReleaseURL is the base URL of the GitHub release downloads.
	defaultReleaseURL = "https://github.com/maisem/tailmix/releases/download"
)

type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Client asks the update server which release to run and installs it.
// ServerURL and ReleaseURL default to tailmix.net and GitHub releases.
type Client struct {
	HTTP                                      HTTPDoer
	ServerURL, ReleaseURL, Root, GOOS, GOARCH string
}
type Release struct{ Version, ArchiveURL, ArchiveName, ChecksumsURL string }

// Query describes the installation asking the update server for its release.
type Query struct {
	// Version is the running tailmix version.
	Version string
	// InstallID is a random identifier of this installation, used only to
	// place it consistently in a gradual rollout.
	InstallID string
	// Manual reports whether a user explicitly asked for the check.
	Manual bool
}

// serverRequest is the body sent to the update server. V is the request
// format version.
type serverRequest struct {
	V         int               `json:"v"`
	Version   string            `json:"version"`
	InstallID string            `json:"installId"`
	Manual    bool              `json:"manual"`
	Hostinfo  *tailcfg.Hostinfo `json:"hostinfo"`
}

// serverResponse names the release to install. An empty Version means stay
// on the running version.
type serverResponse struct {
	Version string `json:"version"`
}

func (c Client) defaults() Client {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 10 * time.Minute}
	}
	if c.ServerURL == "" {
		c.ServerURL = defaultServerURL
	}
	if c.ReleaseURL == "" {
		c.ReleaseURL = defaultReleaseURL
	}
	if c.GOOS == "" {
		c.GOOS = runtime.GOOS
	}
	if c.GOARCH == "" {
		c.GOARCH = runtime.GOARCH
	}
	return c
}

// Check asks the update server which release this installation should run.
// It reports whether that release differs from the running version; the
// server may name an older release to roll an installation back.
func (c Client) Check(ctx context.Context, q Query) (Release, bool, error) {
	c = c.defaults()
	body, err := json.Marshal(serverRequest{
		V:         1,
		Version:   q.Version,
		InstallID: q.InstallID,
		Manual:    q.Manual,
		Hostinfo:  hostinfo.New(),
	})
	if err != nil {
		return Release{}, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ServerURL, bytes.NewReader(body))
	if err != nil {
		return Release{}, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	b, err := c.do(req)
	if err != nil {
		return Release{}, false, err
	}
	var resp serverResponse
	if err := json.Unmarshal(b, &resp); err != nil {
		return Release{}, false, fmt.Errorf("decode update server response: %w", err)
	}
	if resp.Version == "" {
		return Release{}, false, nil
	}
	version := canonicalVersion(resp.Version)
	if !semver.IsValid(version) {
		return Release{}, false, fmt.Errorf("update server named invalid version %q", resp.Version)
	}
	if version == canonicalVersion(q.Version) {
		return Release{}, false, nil
	}
	suffix := ".tar.gz"
	if c.GOOS == "windows" {
		suffix = ".zip"
	}
	base := strings.TrimSuffix(c.ReleaseURL, "/") + "/" + version + "/"
	name := "tailmix_" + c.GOOS + "_" + c.GOARCH + suffix
	return Release{
		Version:      version,
		ArchiveURL:   base + name,
		ArchiveName:  name,
		ChecksumsURL: base + "checksums.txt",
	}, true, nil
}

// canonicalVersion adds the "v" prefix that release tags carry.
func canonicalVersion(v string) string {
	if !strings.HasPrefix(v, "v") {
		return "v" + v
	}
	return v
}

// Apply checks and installs the release the update server names.
func (c Client) Apply(ctx context.Context, q Query) (Release, string, bool, error) {
	r, differs, err := c.Check(ctx, q)
	if err != nil || !differs {
		return r, "", false, err
	}
	old, err := c.Install(ctx, r)
	return r, old, err == nil, err
}

// Install verifies, stages, and atomically activates r. The returned prior
// symlink target can be supplied to Rollback.
func (c Client) Install(ctx context.Context, r Release) (string, error) {
	c = c.defaults()
	if c.Root == "" {
		return "", errors.New("update root is required")
	}
	if !semver.IsValid(r.Version) {
		return "", fmt.Errorf("invalid release version %q", r.Version)
	}
	archive, err := c.get(ctx, r.ArchiveURL)
	if err != nil {
		return "", err
	}
	sums, err := c.get(ctx, r.ChecksumsURL)
	if err != nil {
		return "", err
	}
	if err := verifyChecksum(r.ArchiveName, archive, sums); err != nil {
		return "", err
	}
	if err := c.Recover(); err != nil {
		return "", err
	}
	versions := filepath.Join(c.Root, "versions")
	if err := os.MkdirAll(versions, 0755); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(versions, ".stage-")
	if err != nil {
		return "", err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()
	if err := extractPair(stage, r.ArchiveName, archive); err != nil {
		return "", err
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return "", err
	}
	if err := syncTree(stage); err != nil {
		return "", err
	}
	dest := filepath.Join(versions, r.Version)
	if _, err := os.Stat(dest); err == nil {
		if err := validatePair(dest, c.GOOS); err != nil {
			return "", fmt.Errorf("existing version: %w", err)
		}
		_ = os.RemoveAll(stage)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect version destination: %w", err)
	} else if err := os.Rename(stage, dest); err != nil {
		return "", fmt.Errorf("publish version: %w", err)
	}
	if err := syncDir(versions); err != nil {
		return "", err
	}
	old, err := os.Readlink(filepath.Join(c.Root, "current"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := switchLink(c.Root, filepath.Join("versions", r.Version)); err != nil {
		return "", err
	}
	keep = true
	return old, nil
}

func (c Client) Rollback(target string) error {
	c = c.defaults()
	if c.Root == "" || target == "" {
		return errors.New("update root and rollback target are required")
	}
	clean := filepath.Clean(target)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return errors.New("rollback target escapes update root")
	}
	if err := validatePair(filepath.Join(c.Root, clean), c.GOOS); err != nil {
		return err
	}
	return switchLink(c.Root, clean)
}

// Recover removes artifacts left by interrupted staging or link replacement.
func (c Client) Recover() error {
	if c.Root == "" {
		return errors.New("update root is required")
	}
	ents, err := os.ReadDir(filepath.Join(c.Root, "versions"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".stage-") {
			if err := os.RemoveAll(filepath.Join(c.Root, "versions", e.Name())); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(filepath.Join(c.Root, ".current.new")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (c Client) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	return c.do(req)
}

func (c Client) do(req *http.Request) ([]byte, error) {
	req.Header.Set("User-Agent", "tailmix-updater")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: %s", req.Method, req.URL, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 256<<20))
}

func verifyChecksum(name string, data, sums []byte) error {
	want := ""
	s := bufio.NewScanner(bytes.NewReader(sums))
	for s.Scan() {
		f := strings.Fields(s.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
			want = f[0]
			break
		}
	}
	if err := s.Err(); err != nil {
		return err
	}
	if want == "" {
		return fmt.Errorf("checksum for %q not found", name)
	}
	got := sha256.Sum256(data)
	if !strings.EqualFold(want, hex.EncodeToString(got[:])) {
		return fmt.Errorf("checksum mismatch for %q", name)
	}
	return nil
}

func extractPair(dir, name string, data []byte) error {
	wanted := map[string]bool{"tailmix": false, "tailmixd": false}
	if strings.HasSuffix(name, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return err
		}
		for _, f := range zr.File {
			base := strings.TrimSuffix(filepath.Base(f.Name), ".exe")
			if _, yes := wanted[base]; !yes || f.FileInfo().IsDir() {
				continue
			}
			if wanted[base] {
				return fmt.Errorf("duplicate %s", base)
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			err = writeBinary(dir, base+".exe", rc)
			closeErr := rc.Close()
			if err == nil {
				err = closeErr
			}
			if err != nil {
				return err
			}
			wanted[base] = true
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			base := filepath.Base(h.Name)
			if _, yes := wanted[base]; !yes || h.Typeflag != tar.TypeReg {
				continue
			}
			if wanted[base] {
				return fmt.Errorf("duplicate %s", base)
			}
			if err := writeBinary(dir, base, tr); err != nil {
				return err
			}
			wanted[base] = true
		}
	}
	for n, found := range wanted {
		if !found {
			return fmt.Errorf("archive lacks %s", n)
		}
	}
	return nil
}

func writeBinary(dir, name string, r io.Reader) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
	if err != nil {
		return err
	}
	if _, err = io.Copy(f, io.LimitReader(r, 128<<20)); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}
func validatePair(dir, goos string) error {
	suffix := ""
	if goos == "windows" {
		suffix = ".exe"
	}
	for _, n := range []string{"tailmix" + suffix, "tailmixd" + suffix} {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			return err
		}
	}
	return nil
}
func syncTree(dir string) error { return syncDir(dir) }
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func switchLink(root, target string) error {
	tmp := filepath.Join(root, ".current.new")
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(root, "current")); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(root)
}
