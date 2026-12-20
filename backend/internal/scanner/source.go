package scanner

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	githubOwnerRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	githubRepoRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

type GitHubRepoRef struct {
	Owner         string `json:"owner"`
	Repo          string `json:"repo"`
	Provider      string `json:"provider"`
	NormalizedURL string `json:"normalized_url"`
	DefaultBranch string `json:"default_branch"`
	CommitSHA     string `json:"commit_sha"`
	Description   string `json:"description"`
	Private       bool   `json:"private"`
}

func ParseGitHubURL(raw string) (*GitHubRepoRef, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("repository URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, errors.New("only HTTPS GitHub repository URLs are allowed")
	}
	if u.User != nil {
		return nil, errors.New("credentials inside repository URLs are not permitted")
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, errors.New("custom ports in repository URLs are not permitted")
	}
	host := strings.ToLower(u.Hostname())
	if host != "github.com" {
		return nil, errors.New("only public github.com repository URLs are currently supported")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("query parameters and fragments are not permitted in repository URLs")
	}

	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 {
		return nil, errors.New("expected format: https://github.com/owner/repository")
	}
	owner := parts[0]
	repo := strings.TrimSuffix(parts[1], ".git")
	if !githubOwnerRe.MatchString(owner) || !githubRepoRe.MatchString(repo) || repo == "." || repo == ".." {
		return nil, errors.New("invalid GitHub owner or repository name")
	}

	return &GitHubRepoRef{
		Owner:         owner,
		Repo:          repo,
		Provider:      "github",
		NormalizedURL: fmt.Sprintf("https://github.com/%s/%s", owner, repo),
	}, nil
}

func isPrivateOrBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// Block CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		// Block cloud metadata 169.254.169.254 (already link-local) and TEST-NETs
		if ip4[0] == 192 && ip4[1] == 0 && ip4[2] == 2 {
			return true
		}
		if ip4[0] == 198 && ip4[1] == 51 && ip4[2] == 100 {
			return true
		}
		if ip4[0] == 203 && ip4[1] == 0 && ip4[2] == 113 {
			return true
		}
	}
	return false
}

func NewSafeHTTPClient(timeout time.Duration, allowedHosts []string) *http.Client {
	allowed := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		allowed[strings.ToLower(h)] = true
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, errors.New("host resolved to no IP addresses")
			}
			for _, ip := range ips {
				if isPrivateOrBlockedIP(ip.IP) {
					return nil, fmt.Errorf("blocked connection to non-public IP address")
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirect to non-HTTPS URL blocked")
			}
			if len(allowed) > 0 && !allowed[strings.ToLower(req.URL.Hostname())] {
				return fmt.Errorf("redirect to disallowed host %q blocked", req.URL.Hostname())
			}
			return nil
		},
	}
}

type ArchiveLimits struct {
	MaxExtractedBytes int64
	MaxFiles          int
	MaxCompRatio      int
}

func ExtractZipSafely(zipPath, destDir string, limits ArchiveLimits) (int, int64, error) {
	if limits.MaxExtractedBytes <= 0 {
		limits.MaxExtractedBytes = 200 * 1024 * 1024
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 10000
	}
	if limits.MaxCompRatio <= 0 {
		limits.MaxCompRatio = 100
	}

	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid zip archive: %w", err)
	}
	defer r.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, 0, err
	}
	if err := os.MkdirAll(absDest, 0o700); err != nil {
		return 0, 0, err
	}

	var totalBytes int64
	fileCount := 0

	for _, f := range r.File {
		if fileCount >= limits.MaxFiles {
			return fileCount, totalBytes, fmt.Errorf("archive exceeds maximum file count (%d)", limits.MaxFiles)
		}
		// Reject symlinks and special device entries
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return fileCount, totalBytes, fmt.Errorf("archive contains disallowed symbolic link: %s", f.Name)
		}
		if strings.Contains(f.Name, "\x00") {
			return fileCount, totalBytes, errors.New("archive entry contains null byte")
		}

		// Clean and prevent path traversal
		cleanedName := filepath.Clean(filepath.FromSlash(f.Name))
		if filepath.IsAbs(cleanedName) || strings.HasPrefix(cleanedName, "..") || strings.Contains(cleanedName, string(os.PathSeparator)+".."+string(os.PathSeparator)) {
			return fileCount, totalBytes, fmt.Errorf("archive contains disallowed path traversal entry: %s", f.Name)
		}
		targetPath := filepath.Join(absDest, cleanedName)
		if !strings.HasPrefix(targetPath, absDest+string(os.PathSeparator)) && targetPath != absDest {
			return fileCount, totalBytes, fmt.Errorf("archive entry escapes destination: %s", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o700); err != nil {
				return fileCount, totalBytes, err
			}
			continue
		}

		// Guard against zip bombs using declared ratio when compressed size > 0
		if f.CompressedSize64 > 0 && f.UncompressedSize64 > f.CompressedSize64*uint64(limits.MaxCompRatio) {
			return fileCount, totalBytes, fmt.Errorf("archive entry exceeds compression ratio safety limit: %s", f.Name)
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return fileCount, totalBytes, err
		}

		rc, err := f.Open()
		if err != nil {
			return fileCount, totalBytes, err
		}

		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			_ = rc.Close()
			return fileCount, totalBytes, err
		}

		remaining := limits.MaxExtractedBytes - totalBytes
		written, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
		_ = rc.Close()
		_ = out.Close()
		if copyErr != nil {
			return fileCount, totalBytes, copyErr
		}
		totalBytes += written
		if totalBytes > limits.MaxExtractedBytes {
			return fileCount, totalBytes, fmt.Errorf("archive exceeds maximum extracted size (%d bytes)", limits.MaxExtractedBytes)
		}
		if f.CompressedSize64 > 1024 && uint64(written) > f.CompressedSize64*uint64(limits.MaxCompRatio) {
			return fileCount, totalBytes, fmt.Errorf("archive entry expanded past compression ratio limit: %s", f.Name)
		}
		fileCount++
	}

	return fileCount, totalBytes, nil
}

func ExtractTarGzSafely(tgzReader io.Reader, destDir string, limits ArchiveLimits) (int, int64, error) {
	if limits.MaxExtractedBytes <= 0 {
		limits.MaxExtractedBytes = 200 * 1024 * 1024
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 10000
	}

	gzr, err := gzip.NewReader(tgzReader)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid gzip stream: %w", err)
	}
	defer gzr.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, 0, err
	}
	if err := os.MkdirAll(absDest, 0o700); err != nil {
		return 0, 0, err
	}

	tr := tar.NewReader(gzr)
	var totalBytes int64
	fileCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fileCount, totalBytes, fmt.Errorf("read tar entry: %w", err)
		}
		// Skip GitHub's single top-level wrapper folder (owner-repo-sha/)
		name := strings.TrimPrefix(hdr.Name, "./")
		if idx := strings.Index(name, "/"); idx >= 0 {
			name = name[idx+1:]
		} else {
			continue
		}
		if name == "" {
			continue
		}

		// Ignore symlinks, hardlinks, and device nodes safely rather than extracting them
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink ||
			hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock || hdr.Typeflag == tar.TypeFifo {
			continue
		}

		cleaned := filepath.Clean(filepath.FromSlash(name))
		if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") {
			return fileCount, totalBytes, fmt.Errorf("tar archive contains path traversal entry")
		}
		targetPath := filepath.Join(absDest, cleaned)
		if !strings.HasPrefix(targetPath, absDest+string(os.PathSeparator)) && targetPath != absDest {
			return fileCount, totalBytes, fmt.Errorf("tar archive entry escapes destination")
		}

		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(targetPath, 0o700); err != nil {
				return fileCount, totalBytes, err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}

		if fileCount >= limits.MaxFiles {
			return fileCount, totalBytes, fmt.Errorf("repository archive exceeds maximum file count (%d)", limits.MaxFiles)
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return fileCount, totalBytes, err
		}
		out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return fileCount, totalBytes, err
		}
		remaining := limits.MaxExtractedBytes - totalBytes
		written, copyErr := io.Copy(out, io.LimitReader(tr, remaining+1))
		_ = out.Close()
		if copyErr != nil {
			return fileCount, totalBytes, copyErr
		}
		totalBytes += written
		if totalBytes > limits.MaxExtractedBytes {
			return fileCount, totalBytes, fmt.Errorf("repository archive exceeds maximum extracted size (%d bytes)", limits.MaxExtractedBytes)
		}
		fileCount++
	}
	return fileCount, totalBytes, nil
}

func FetchGitHubRepository(ctx context.Context, apiBaseURL, token string, ref *GitHubRepoRef, destDir string, maxDownloadBytes int64, limits ArchiveLimits) (*GitHubRepoRef, string, error) {
	client := NewSafeHTTPClient(90*time.Second, []string{
		"api.github.com",
		"codeload.github.com",
		"github.com",
		"objects.githubusercontent.com",
	})

	metaURL := fmt.Sprintf("%s/repos/%s/%s", strings.TrimRight(apiBaseURL, "/"), url.PathEscape(ref.Owner), url.PathEscape(ref.Repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "SupplyShield/1.0")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch GitHub repository metadata: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "", errors.New("GitHub repository not found or not public")
	}
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return nil, "", fmt.Errorf("GitHub API rate limit or access denied (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("GitHub API returned HTTP %d", resp.StatusCode)
	}

	var repoMeta struct {
		DefaultBranch string `json:"default_branch"`
		Description   string `json:"description"`
		Private       bool   `json:"private"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2*1024*1024)).Decode(&repoMeta); err != nil {
		return nil, "", fmt.Errorf("decode GitHub metadata: %w", err)
	}
	if repoMeta.Private {
		return nil, "", errors.New("private GitHub repositories are not supported without OAuth integration")
	}
	ref.DefaultBranch = repoMeta.DefaultBranch
	ref.Description = repoMeta.Description
	if ref.DefaultBranch == "" {
		ref.DefaultBranch = "main"
	}

	// Best-effort commit SHA lookup
	commitURL := fmt.Sprintf("%s/repos/%s/%s/commits/%s", strings.TrimRight(apiBaseURL, "/"), url.PathEscape(ref.Owner), url.PathEscape(ref.Repo), url.PathEscape(ref.DefaultBranch))
	creq, err := http.NewRequestWithContext(ctx, http.MethodGet, commitURL, nil)
	if err == nil {
		creq.Header.Set("Accept", "application/vnd.github+json")
		creq.Header.Set("User-Agent", "SupplyShield/1.0")
		if token != "" {
			creq.Header.Set("Authorization", "Bearer "+token)
		}
		if cresp, cerr := client.Do(creq); cerr == nil {
			var cm struct {
				SHA string `json:"sha"`
			}
			if cresp.StatusCode >= 200 && cresp.StatusCode < 300 {
				_ = json.NewDecoder(io.LimitReader(cresp.Body, 1*1024*1024)).Decode(&cm)
				ref.CommitSHA = cm.SHA
			}
			_ = cresp.Body.Close()
		}
	}

	tarRef := ref.DefaultBranch
	if ref.CommitSHA != "" {
		tarRef = ref.CommitSHA
	}
	tarURL := fmt.Sprintf("%s/repos/%s/%s/tarball/%s", strings.TrimRight(apiBaseURL, "/"), url.PathEscape(ref.Owner), url.PathEscape(ref.Repo), url.PathEscape(tarRef))
	treq, err := http.NewRequestWithContext(ctx, http.MethodGet, tarURL, nil)
	if err != nil {
		return nil, "", err
	}
	treq.Header.Set("User-Agent", "SupplyShield/1.0")
	if token != "" {
		treq.Header.Set("Authorization", "Bearer "+token)
	}
	tresp, err := client.Do(treq)
	if err != nil {
		return nil, "", fmt.Errorf("download GitHub repository archive: %w", err)
	}
	defer tresp.Body.Close()
	if tresp.StatusCode < 200 || tresp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("GitHub tarball download returned HTTP %d", tresp.StatusCode)
	}

	hasher := sha256.New()
	limited := io.LimitReader(tresp.Body, maxDownloadBytes)
	tee := io.TeeReader(limited, hasher)
	if _, _, err := ExtractTarGzSafely(tee, destDir, limits); err != nil {
		return nil, "", err
	}
	return ref, hex.EncodeToString(hasher.Sum(nil)), nil
}

type SBOMFormatInfo struct {
	Format      string // cyclonedx-json | spdx-json
	SpecVersion string
	Valid       bool
	Notes       []string
}

func DetectAndValidateSBOM(data []byte) (*SBOMFormatInfo, error) {
	if len(data) == 0 {
		return nil, errors.New("empty SBOM file")
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid JSON in SBOM: %w", err)
	}

	if bf, ok := raw["bomFormat"].(string); ok && strings.EqualFold(bf, "CycloneDX") {
		spec, _ := raw["specVersion"].(string)
		notes := []string{}
		if spec == "" {
			return nil, errors.New("CycloneDX specVersion required")
		}
		items, ok := raw["components"].([]any)
		if !ok {
			return nil, errors.New("Expected a components array")
		}
		refs := map[string]bool{}
		for _, value := range items {
			item, ok := value.(map[string]any)
			name, _ := item["name"].(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, errors.New("Each inventory item needs a name")
			}
			if ref, _ := item["bom-ref"].(string); ref != "" {
				if refs[ref] {
					return nil, errors.New("Duplicate component reference")
				}
				refs[ref] = true
			}
		}
		return &SBOMFormatInfo{
			Format:      "cyclonedx-json",
			SpecVersion: spec,
			Valid:       true,
			Notes:       notes,
		}, nil
	}

	if sv, ok := raw["spdxVersion"].(string); ok && strings.HasPrefix(strings.ToUpper(sv), "SPDX-") {
		notes := []string{}
		items, ok := raw["packages"].([]any)
		if !ok {
			return nil, errors.New("Expected a packages array")
		}
		refs := map[string]bool{}
		for _, value := range items {
			item, ok := value.(map[string]any)
			name, _ := item["name"].(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, errors.New("Each inventory item needs a name")
			}
			if ref, _ := item["SPDXID"].(string); ref != "" {
				if refs[ref] {
					return nil, errors.New("Duplicate component reference")
				}
				refs[ref] = true
			}
		}
		return &SBOMFormatInfo{
			Format:      "spdx-json",
			SpecVersion: sv,
			Valid:       true,
			Notes:       notes,
		}, nil
	}

	return nil, errors.New("unrecognized SBOM format: expected CycloneDX JSON or SPDX JSON")
}

func IsZipMagic(data []byte) bool {
	return len(data) >= 4 && data[0] == 0x50 && data[1] == 0x4b &&
		((data[2] == 0x03 && data[3] == 0x04) || (data[2] == 0x05 && data[3] == 0x06) || (data[2] == 0x07 && data[3] == 0x08))
}
