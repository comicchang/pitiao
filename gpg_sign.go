package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var errInvalidPassphrase = errors.New("invalid GPG passphrase")

func isValidKeygrip(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func assuanSucceeded(out string) bool {
	hasOK := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "ERR ") || line == "ERR" {
			return false
		}
		if line == "OK" || strings.HasPrefix(line, "OK ") {
			hasOK = true
		}
	}
	return hasOK
}

func reloadGPGAgent(ctx context.Context) error {
	// Always detach from caller cancellation so cleanup/lockdown executes even after req.ctx cancels.
	cmdCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "gpg-connect-agent", "reloadagent", "/bye").CombinedOutput()
	if err != nil || !assuanSucceeded(string(out)) {
		return fmt.Errorf("reloadagent failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// clearGPGCache explicitly clears the passphrase cache for the target keygrip using
// --mode=normal (required on GnuPG 2.4+) and verifies Assuan OK/!ERR.
// Uses context.WithoutCancel so post-sign cleanup ALWAYS runs even if caller ctx was canceled.
func clearGPGCache(ctx context.Context, keygrip string) error {
	keygrip = strings.TrimSpace(keygrip)
	if keygrip == "" {
		return reloadGPGAgent(ctx)
	}
	if !isValidKeygrip(keygrip) {
		return fmt.Errorf("invalid keygrip format: %q", keygrip)
	}
	cmdCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "gpg-connect-agent", "CLEAR_PASSPHRASE --mode=normal "+keygrip, "/bye").CombinedOutput()
	if err != nil || !assuanSucceeded(string(out)) {
		return fmt.Errorf("CLEAR_PASSPHRASE(%s) failed: %s", keygrip, strings.TrimSpace(string(out)))
	}
	return nil
}

func gpgCLocaleEnv() []string {
	return append(os.Environ(), "LC_ALL=C", "LANGUAGE=C")
}

func isBadPassphraseOutput(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "bad passphrase") ||
		strings.Contains(low, "decryption failed") ||
		strings.Contains(low, "no passphrase given") ||
		strings.Contains(low, "passphrase is too")
}

func clearOrReloadGPG(ctx context.Context, keygrip string) error {
	if err := clearGPGCache(ctx, keygrip); err != nil {
		if reloadErr := reloadGPGAgent(ctx); reloadErr != nil {
			return fmt.Errorf("clear cache failed (%v) and reloadagent failed (%v)", err, reloadErr)
		}
	}
	return nil
}

// signPayloadGPG clears any cached signing key first (preventing wrong-passphrase fail-open),
// signs the exact SHA-256-verified payload via loopback passphrase-fd 0, and verifies
// post-sign cache clearance before releasing the signature.
func verifyGPGPassphrase(ctx context.Context, cfg *Config, passphrase string) error {
	if err := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip); err != nil {
		return fmt.Errorf("pre-verify cache clear failed: %w", err)
	}
	tmpDir, err := os.MkdirTemp("", "pitiao-gpgverify-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	inPath := filepath.Join(tmpDir, "probe")
	outPath := filepath.Join(tmpDir, "probe.sig")
	if err := os.WriteFile(inPath, []byte("pitiao-passphrase-check\n"), 0o600); err != nil {
		return err
	}

	args := []string{
		"--batch", "--yes", "--no-tty",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
		"--detach-sign", "--no-armor",
	}
	if cfg.GPGSignKeyID != "" {
		args = append(args, "-u", cfg.GPGSignKeyID)
	}
	args = append(args, "--output", outPath, "--", inPath)

	cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "gpg", args...)
	cmd.Env = gpgCLocaleEnv()
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	_ = clearOrReloadGPG(context.Background(), cfg.GPGSignKeygrip)
	if runErr != nil {
		out := strings.TrimSpace(buf.String())
		if isBadPassphraseOutput(out) {
			return errInvalidPassphrase
		}
		return fmt.Errorf("gpg passphrase verify failed: %s", out)
	}
	return nil
}

func signPayloadGPG(ctx context.Context, cfg *Config, spec *gpgSignSpec, passphrase string) (string, error) {
	if spec == nil || len(spec.Payload) == 0 {
		return "", errors.New("empty signing payload")
	}
	sum := sha256.Sum256(spec.Payload)
	if hex.EncodeToString(sum[:]) != spec.SHA256 {
		return "", errors.New("TOCTOU detected: payload SHA256 mismatch")
	}
	if err := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip); err != nil {
		return "", fmt.Errorf("pre-sign cache clear failed: %w", err)
	}

	tmpDir, err := os.MkdirTemp("", "pitiao-gpgsign-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	inPath := filepath.Join(tmpDir, "payload")
	outPath := filepath.Join(tmpDir, "payload.sig")
	if err := os.WriteFile(inPath, spec.Payload, 0o600); err != nil {
		return "", err
	}

	args := []string{
		"--batch", "--yes", "--no-tty",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
	}
	if cfg.GPGSignKeyID != "" {
		args = append(args, "-u", cfg.GPGSignKeyID)
	}
	args = append(args, "--output", outPath)
	switch spec.Mode {
	case "detach-armor":
		args = append(args, "--detach-sign", "--armor")
	case "clearsign":
		args = append(args, "--clearsign")
	case "detach", "":
		args = append(args, "--detach-sign", "--no-armor")
	default:
		return "", fmt.Errorf("unsupported gpg sign mode: %q", spec.Mode)
	}
	args = append(args, "--", inPath)

	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "gpg", args...)
	cmd.Env = gpgCLocaleEnv()
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	runErr := cmd.Run()
	clearErr := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip)
	if clearErr != nil {
		if runErr != nil {
			return "", fmt.Errorf("gpg sign failed (%s) and post-sign cache clear also failed: %w", strings.TrimSpace(buf.String()), clearErr)
		}
		return "", fmt.Errorf("post-sign cache clear failed (refusing to release signature): %w", clearErr)
	}
	if runErr != nil {
		out := strings.TrimSpace(buf.String())
		if isBadPassphraseOutput(out) {
			return "", errInvalidPassphrase
		}
		return "", fmt.Errorf("gpg sign failed: %s", out)
	}
	sigBytes, err := os.ReadFile(outPath)
	if err != nil || len(sigBytes) == 0 {
		return "", errors.New("signature output missing or empty")
	}
	if spec.Mode == "detach" || spec.Mode == "" {
		return base64.StdEncoding.EncodeToString(sigBytes), nil
	}
	return string(sigBytes), nil
}

// --- Optional Arch Linux Package Repository Pipeline (enabled when REPO_INCOMING_DIR & REPO_ROOT are set) ---

func isSupportedRepoArch(arch string) bool {
	return arch == "x86_64" || arch == "aarch64" || arch == "any"
}

func readPkgInfo(pkgPath string) (pkgname, pkgver, arch string, err error) {
	absPath, err := filepath.Abs(pkgPath)
	if err != nil {
		return "", "", "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "tar", "--force-local", "-I", "zstd", "-xOf", absPath, ".PKGINFO")
	out, err := cmd.Output()
	if err != nil {
		cmd2 := exec.CommandContext(ctx, "tar", "--force-local", "-I", "zstd", "-xOf", absPath, "./.PKGINFO")
		out, err = cmd2.Output()
		if err != nil {
			return "", "", "", fmt.Errorf("failed reading .PKGINFO from %s: %w", filepath.Base(pkgPath), err)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "pkgname = ") {
			pkgname = strings.TrimSpace(strings.TrimPrefix(line, "pkgname = "))
		} else if strings.HasPrefix(line, "pkgver = ") {
			pkgver = strings.TrimSpace(strings.TrimPrefix(line, "pkgver = "))
		} else if strings.HasPrefix(line, "arch = ") {
			arch = strings.TrimSpace(strings.TrimPrefix(line, "arch = "))
		}
	}
	if pkgname == "" {
		pkgname = filepath.Base(pkgPath)
	}
	if !isSupportedRepoArch(arch) {
		return "", "", "", fmt.Errorf("unsupported or missing arch %q in .PKGINFO for %s", arch, filepath.Base(pkgPath))
	}
	return pkgname, pkgver, arch, nil
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func copyRegularFile(src, dst string, mode os.FileMode) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular file: %s", filepath.Base(src))
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

func scanIncomingPackages(incomingDir string) ([]pkgSpec, error) {
	entries, err := os.ReadDir(incomingDir)
	if err != nil {
		return nil, err
	}
	var pkgs []pkgSpec
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".pkg.tar.zst") {
			continue
		}
		fullPath := filepath.Join(incomingDir, name)
		info, err := os.Lstat(fullPath)
		if err != nil {
			return nil, err
		}
		// Reject symlinks and non-regular files to prevent exfiltration via rclone -L.
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing non-regular file/symlink in incoming dir: %s", name)
		}
		sum, sz, err := fileSHA256(fullPath)
		if err != nil {
			return nil, err
		}
		pkgname, pkgver, arch, err := readPkgInfo(fullPath)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, pkgSpec{
			Filename: name,
			Path:     fullPath,
			Size:     sz,
			PkgName:  pkgname,
			PkgVer:   pkgver,
			Arch:     arch,
			SHA256:   sum,
		})
	}
	sort.Slice(pkgs, func(i, j int) bool { return pkgs[i].Filename < pkgs[j].Filename })
	kept, dropped := dedupeIncomingPackages(pkgs)
	for _, old := range dropped {
		if err := os.Remove(old.Path); err != nil && !os.IsNotExist(err) {
			log.Printf("warn: failed to remove superseded incoming package %s: %v", old.Filename, err)
		} else {
			_ = os.Remove(old.Path + ".sig")
			log.Printf("auto-pruned superseded incoming package: %s (%s %s)", old.Filename, old.PkgName, old.PkgVer)
		}
	}
	return kept, nil
}

func compareArchPkgVer(a, b string) int {
	if a == b {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "vercmp", a, b).Output()
	if err == nil {
		s := strings.TrimSpace(string(out))
		if strings.HasPrefix(s, "-") {
			return -1
		}
		if s == "0" {
			return 0
		}
		return 1
	}
	if a < b {
		return -1
	}
	return 1
}

func isNewerPkgSpec(candidate, current pkgSpec) bool {
	if cmp := compareArchPkgVer(candidate.PkgVer, current.PkgVer); cmp != 0 {
		return cmp > 0
	}
	ci, cerr := os.Stat(candidate.Path)
	ui, uerr := os.Stat(current.Path)
	if cerr == nil && uerr == nil && !ci.ModTime().Equal(ui.ModTime()) {
		return ci.ModTime().After(ui.ModTime())
	}
	return candidate.Filename > current.Filename
}

// dedupeIncomingPackages resolves duplicate (pkgname, target-arch) entries in incoming
// by keeping the newest package version and returning older duplicates for cleanup.
func dedupeIncomingPackages(pkgs []pkgSpec) (kept []pkgSpec, dropped []pkgSpec) {
	bestIdx := make(map[string]int, len(pkgs)*2)
	superseded := make([]bool, len(pkgs))

	for i, p := range pkgs {
		targets := []string{p.Arch}
		if p.Arch == "any" {
			targets = []string{"x86_64", "aarch64"}
		}
		for _, ta := range targets {
			key := p.PkgName + "\x00" + ta
			if prev, ok := bestIdx[key]; ok {
				if isNewerPkgSpec(p, pkgs[prev]) {
					superseded[prev] = true
					bestIdx[key] = i
				} else {
					superseded[i] = true
				}
			} else {
				bestIdx[key] = i
			}
		}
	}

	for i, p := range pkgs {
		if superseded[i] {
			dropped = append(dropped, p)
		} else {
			kept = append(kept, p)
		}
	}
	return kept, dropped
}

func repoBatchDigest(pkgs []pkgSpec) string {
	var b strings.Builder
	for _, p := range pkgs {
		b.WriteString(p.Filename)
		b.WriteByte(':')
		b.WriteString(p.SHA256)
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func signSinglePackage(ctx context.Context, keyID, pkgPath, sigPath, passphrase string) error {
	args := []string{
		"--batch", "--yes", "--no-tty",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
		"--detach-sign", "--no-armor",
	}
	if keyID != "" {
		args = append(args, "-u", keyID)
	}
	args = append(args, "--output", sigPath, "--", pkgPath)

	cmdCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, "gpg", args...)
	cmd.Env = gpgCLocaleEnv()
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if isBadPassphraseOutput(msg) {
			return errInvalidPassphrase
		}
		return fmt.Errorf("gpg sign %s failed: %s", filepath.Base(pkgPath), msg)
	}
	info, err := os.Stat(sigPath)
	if err != nil || info.Size() == 0 {
		return fmt.Errorf("signature file missing/empty for %s", filepath.Base(pkgPath))
	}
	return nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		_ = os.Chmod(dst, 0o644)
		return nil
	}
	tmp := dst + ".tmp"
	if err := copyRegularFile(src, tmp, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o644)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Remove(src)
}

func ensurePublicRepoDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

func runRepoAdd(ctx context.Context, archDir, repoDBName string, pkgPaths []string) error {
	if len(pkgPaths) == 0 {
		return fmt.Errorf("repo-add (%s): no new packages provided", filepath.Base(archDir))
	}
	sorted := append([]string(nil), pkgPaths...)
	sort.Strings(sorted)
	db := filepath.Join(archDir, repoDBName)
	// Use -R (without -n) on ONLY this batch's new packages so:
	// 1) version upgrades cleanly remove old package files, and
	// 2) same-version rebuilds/re-signs update DB checksums & PGPSIG instead of leaving stale metadata.
	args := append([]string{"-R", db}, sorted...)
	cmdCtx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cmdCtx, "repo-add", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("repo-add (%s) failed: %s", filepath.Base(archDir), strings.TrimSpace(string(out)))
	}
	// Ensure generated repo DB & files archives are world-readable (0644) despite process UMask=0077.
	stem := strings.SplitN(repoDBName, ".db", 2)[0]
	if stem != "" {
		dirEntries, readErr := os.ReadDir(archDir)
		if readErr == nil {
			for _, de := range dirEntries {
				name := de.Name()
				if !strings.HasPrefix(name, stem+".db") && !strings.HasPrefix(name, stem+".files") {
					continue
				}
				full := filepath.Join(archDir, name)
				if info, lErr := os.Lstat(full); lErr == nil && info.Mode().IsRegular() {
					_ = os.Chmod(full, 0o644)
				}
			}
		}
	}
	return nil
}

// syncRcloneRemote syncs ONLY architectures explicitly touched in this publish batch
// and refuses to run `rclone sync` on an empty local directory (preventing remote wipes).
func syncRcloneRemote(ctx context.Context, repoRoot, rcloneRemote string, touchedArches []string) error {
	if strings.TrimSpace(rcloneRemote) == "" || len(touchedArches) == 0 {
		return nil
	}
	remoteBase := strings.TrimRight(rcloneRemote, "/")
	var wg sync.WaitGroup
	errs := make(chan error, len(touchedArches))
	for _, arch := range touchedArches {
		src := filepath.Join(repoRoot, arch)
		entries, err := filepath.Glob(filepath.Join(src, "*.pkg.tar.zst"))
		if err != nil || len(entries) == 0 {
			errs <- fmt.Errorf("refusing rclone sync for empty local arch directory %s", arch)
			continue
		}
		wg.Add(1)
		go func(a, localDir string) {
			defer wg.Done()
			dst := remoteBase + "/" + a + "/"
			cmdCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			out, err := exec.CommandContext(cmdCtx, "rclone", "sync", "-L", "--transfers", "16", "--checkers", "16", localDir, dst).CombinedOutput()
			if err != nil {
				errs <- fmt.Errorf("rclone %s failed: %s", a, strings.TrimSpace(string(out)))
			}
		}(arch, src)
	}
	wg.Wait()
	close(errs)
	var msgs []string
	for e := range errs {
		msgs = append(msgs, e.Error())
	}
	if len(msgs) > 0 {
		return errors.New(strings.Join(msgs, "; "))
	}
	return nil
}

// signAndPublishRepo copies approved packages into a private 0700 staging directory,
// verifies SHA-256 on the staged copies (eliminating incoming->sign->move TOCTOU),
// signs them under signMu (releasing signMu immediately after cache clear so SSH/GPG
// requests are never blocked by repo-add/rclone), publishes atomically into RepoRoot,
// runs repo-add, and syncs ONLY touched non-empty architectures.
func signAndPublishRepo(ctx context.Context, cfg *Config, pkgs []pkgSpec, passphrase string, withSignLock func(func() error) error) (string, error) {
	if len(pkgs) == 0 {
		return "", errors.New("no packages in request")
	}
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		return "", errors.New("REPO_ROOT not configured")
	}
	// Pre-validate all architectures and reject duplicate (pkgname, target-arch) entries
	// in the same batch so `repo-add -R` never self-deletes an earlier file in the same invocation.
	seenTarget := make(map[string]string, len(pkgs)*2)
	for _, p := range pkgs {
		if !isSupportedRepoArch(p.Arch) {
			return "", fmt.Errorf("unsupported package arch %q for %s", p.Arch, p.Filename)
		}
		targets := []string{p.Arch}
		if p.Arch == "any" {
			targets = []string{"x86_64", "aarch64"}
		}
		for _, ta := range targets {
			key := p.PkgName + "\x00" + ta
			if prev, exists := seenTarget[key]; exists {
				return "", fmt.Errorf("duplicate package %q for arch %s in same batch (%s vs %s); remove older version from incoming first", p.PkgName, ta, prev, p.Filename)
			}
			seenTarget[key] = p.Filename
		}
	}

	stageDir, err := os.MkdirTemp("", "pitiao-repo-stage-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stageDir)
	_ = os.Chmod(stageDir, 0o700)

	stagedPkgs := make([]pkgSpec, len(pkgs))
	for i, p := range pkgs {
		dst := filepath.Join(stageDir, p.Filename)
		if err := copyRegularFile(p.Path, dst, 0o600); err != nil {
			return "", fmt.Errorf("stage copy %s failed: %w", p.Filename, err)
		}
		sum, sz, err := fileSHA256(dst)
		if err != nil {
			return "", err
		}
		if sum != p.SHA256 || sz != p.Size {
			return "", fmt.Errorf("TOCTOU detected: %s changed before staging", p.Filename)
		}
		staged := p
		staged.Path = dst
		stagedPkgs[i] = staged
	}

	sigPaths := make([]string, len(stagedPkgs))
	signBlock := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip); err != nil {
			return fmt.Errorf("pre-sign cache clear failed: %w", err)
		}
		for i, p := range stagedPkgs {
			sigPath := p.Path + ".sig"
			if err := signSinglePackage(ctx, cfg.GPGSignKeyID, p.Path, sigPath, passphrase); err != nil {
				if clearErr := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip); clearErr != nil {
					return fmt.Errorf("package sign failed (%v) and cache clear also failed: %w", err, clearErr)
				}
				return err
			}
			sigPaths[i] = sigPath
		}
		if err := clearOrReloadGPG(ctx, cfg.GPGSignKeygrip); err != nil {
			return fmt.Errorf("post-sign cache clear failed: %w", err)
		}
		return nil
	}
	if withSignLock != nil {
		err = withSignLock(signBlock)
	} else {
		err = signBlock()
	}
	if err != nil {
		return "", err
	}

	if err := ensurePublicRepoDir(cfg.RepoRoot); err != nil {
		return "", err
	}
	x86Dir := filepath.Join(cfg.RepoRoot, "x86_64")
	armDir := filepath.Join(cfg.RepoRoot, "aarch64")
	var x86Added []string
	var armAdded []string
	published := make([]string, 0, len(stagedPkgs))

	for i, p := range stagedPkgs {
		sigSrc := sigPaths[i]
		sigName := p.Filename + ".sig"
		switch p.Arch {
		case "x86_64":
			if err := ensurePublicRepoDir(x86Dir); err != nil {
				return "", err
			}
			dstPkg := filepath.Join(x86Dir, p.Filename)
			if err := moveFile(p.Path, dstPkg); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(x86Dir, sigName)); err != nil {
				return "", err
			}
			x86Added = append(x86Added, dstPkg)
		case "aarch64":
			if err := ensurePublicRepoDir(armDir); err != nil {
				return "", err
			}
			dstPkg := filepath.Join(armDir, p.Filename)
			if err := moveFile(p.Path, dstPkg); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(armDir, sigName)); err != nil {
				return "", err
			}
			armAdded = append(armAdded, dstPkg)
		case "any":
			if err := ensurePublicRepoDir(x86Dir); err != nil {
				return "", err
			}
			if err := ensurePublicRepoDir(armDir); err != nil {
				return "", err
			}
			dstX86 := filepath.Join(x86Dir, p.Filename)
			dstArm := filepath.Join(armDir, p.Filename)
			if err := moveFile(p.Path, dstX86); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(x86Dir, sigName)); err != nil {
				return "", err
			}
			_ = os.Remove(dstArm)
			_ = os.Remove(filepath.Join(armDir, sigName))
			if err := os.Symlink(filepath.Join("..", "x86_64", p.Filename), dstArm); err != nil {
				return "", err
			}
			if err := os.Symlink(filepath.Join("..", "x86_64", sigName), filepath.Join(armDir, sigName)); err != nil {
				return "", err
			}
			x86Added = append(x86Added, dstX86)
			armAdded = append(armAdded, dstArm)
		}
		published = append(published, fmt.Sprintf("%s %s (%s)", p.PkgName, p.PkgVer, p.Arch))
	}

	var touchedArches []string
	if len(armAdded) > 0 {
		if err := runRepoAdd(ctx, armDir, cfg.RepoDBName, armAdded); err != nil {
			return "", err
		}
		touchedArches = append(touchedArches, "aarch64")
	}
	if len(x86Added) > 0 {
		if err := runRepoAdd(ctx, x86Dir, cfg.RepoDBName, x86Added); err != nil {
			return "", err
		}
		touchedArches = append(touchedArches, "x86_64")
	}
	if err := syncRcloneRemote(ctx, cfg.RepoRoot, cfg.RcloneRemote, touchedArches); err != nil {
		return "", err
	}

	// Remove incoming originals only after repo-add and rclone sync succeeded, verifying SHA-256 matches.
	for _, orig := range pkgs {
		if sum, sz, err := fileSHA256(orig.Path); err == nil && sum == orig.SHA256 && sz == orig.Size {
			_ = os.Remove(orig.Path)
		}
	}

	return fmt.Sprintf("Published %d package(s): %s", len(published), strings.Join(published, ", ")), nil
}
