package main

import (
	"bytes"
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
)

var errInvalidPassphrase = errors.New("invalid GPG passphrase")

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

func clearGPGCache(keygrip string) {
	keygrip = strings.TrimSpace(keygrip)
	if keygrip != "" {
		cmd := exec.Command("gpg-connect-agent", "CLEAR_PASSPHRASE --mode=normal "+keygrip, "/bye")
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("warn: CLEAR_PASSPHRASE failed: %v (%s)", err, strings.TrimSpace(string(out)))
		}
		return
	}
	_ = exec.Command("gpg-connect-agent", "reloadagent", "/bye").Run()
}

func isBadPassphraseOutput(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "bad passphrase") ||
		strings.Contains(low, "decryption failed") ||
		strings.Contains(low, "no passphrase given") ||
		strings.Contains(low, "pinentry")
}

func signPayloadGPG(cfg *Config, spec *gpgSignSpec, passphrase string) (string, error) {
	if spec == nil || len(spec.Payload) == 0 {
		return "", errors.New("empty signing payload")
	}
	sum := sha256.Sum256(spec.Payload)
	if hex.EncodeToString(sum[:]) != spec.SHA256 {
		return "", errors.New("TOCTOU detected: payload SHA256 mismatch")
	}

	defer clearGPGCache(cfg.GPGSignKeygrip)

	tmpDir, err := os.MkdirTemp("", "gw-gpgsign-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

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

	cmd := exec.Command("gpg", args...)
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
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
	clearGPGCache(cfg.GPGSignKeygrip)
	if spec.Mode == "detach" || spec.Mode == "" {
		return base64.StdEncoding.EncodeToString(sigBytes), nil
	}
	return string(sigBytes), nil
}

// --- Optional Arch Linux Package Repository Pipeline (enabled when REPO_INCOMING_DIR & REPO_ROOT are set) ---

func readPkgInfo(pkgPath string) (pkgname, pkgver, arch string, err error) {
	cmd := exec.Command("tar", "-I", "zstd", "-xOf", pkgPath, ".PKGINFO")
	out, err := cmd.Output()
	if err != nil {
		cmd2 := exec.Command("tar", "-I", "zstd", "-xOf", pkgPath, "./.PKGINFO")
		out, err = cmd2.Output()
		if err != nil {
			return "", "", "", fmt.Errorf("missing or unreadable .PKGINFO in %s: %w", filepath.Base(pkgPath), err)
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "pkgname":
			if pkgname == "" {
				pkgname = v
			}
		case "pkgver":
			if pkgver == "" {
				pkgver = v
			}
		case "arch":
			if arch == "" {
				arch = v
			}
		}
	}
	if pkgname == "" || pkgver == "" || arch == "" {
		return "", "", "", fmt.Errorf("incomplete .PKGINFO in %s", filepath.Base(pkgPath))
	}
	return pkgname, pkgver, arch, nil
}

func scanIncomingPackages(dir string) ([]pkgSpec, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("REPO_INCOMING_DIR not configured")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".pkg.tar.zst") {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	pkgs := make([]pkgSpec, 0, len(names))
	for _, name := range names {
		full := filepath.Join(dir, name)
		pkgname, pkgver, arch, err := readPkgInfo(full)
		if err != nil {
			return nil, err
		}
		sum, size, err := fileSHA256(full)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, pkgSpec{
			Filename: name,
			Path:     full,
			Size:     size,
			PkgName:  pkgname,
			PkgVer:   pkgver,
			Arch:     arch,
			SHA256:   sum,
		})
	}
	return pkgs, nil
}

func repoBatchDigest(pkgs []pkgSpec) string {
	h := sha256.New()
	for _, p := range pkgs {
		h.Write([]byte(p.Filename))
		h.Write([]byte{0})
		h.Write([]byte(p.SHA256))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func verifyPackagesUnchanged(pkgs []pkgSpec) error {
	for _, p := range pkgs {
		sum, _, err := fileSHA256(p.Path)
		if err != nil {
			return fmt.Errorf("package disappeared before signing (%s): %w", p.Filename, err)
		}
		if sum != p.SHA256 {
			return fmt.Errorf("TOCTOU detected: %s SHA256 changed after approval creation", p.Filename)
		}
	}
	return nil
}

func signSinglePackage(gpgKeyID, pkgPath, sigPath, passphrase string) error {
	_ = os.Remove(sigPath)
	args := []string{
		"--batch", "--yes", "--no-tty",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
		"--detach-sign", "--no-armor",
	}
	if gpgKeyID != "" {
		args = append(args, "-u", gpgKeyID)
	}
	args = append(args, "--output", sigPath, "--", pkgPath)

	cmd := exec.Command("gpg", args...)
	cmd.Stdin = strings.NewReader(passphrase + "\n")
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		out := strings.TrimSpace(buf.String())
		_ = os.Remove(sigPath)
		if isBadPassphraseOutput(out) {
			return errInvalidPassphrase
		}
		return fmt.Errorf("gpg sign %s failed: %s", filepath.Base(pkgPath), out)
	}
	info, err := os.Stat(sigPath)
	if err != nil || info.Size() == 0 {
		return fmt.Errorf("signature file missing or empty: %s", sigPath)
	}
	return nil
}

func moveFile(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		_ = os.Chmod(dst, 0o644)
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Remove(src)
}

func runRepoAdd(archDir, repoDBName string) error {
	entries, err := filepath.Glob(filepath.Join(archDir, "*.pkg.tar.zst"))
	if err != nil || len(entries) == 0 {
		return err
	}
	sort.Strings(entries)
	db := filepath.Join(archDir, repoDBName)
	args1 := append([]string{"-R", "-n", db}, entries...)
	_ = exec.Command("repo-add", args1...).Run()

	entries2, err := filepath.Glob(filepath.Join(archDir, "*.pkg.tar.zst"))
	if err != nil || len(entries2) == 0 {
		return err
	}
	sort.Strings(entries2)
	args2 := append([]string{"-R", "-n", db}, entries2...)
	out, err := exec.Command("repo-add", args2...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("repo-add (%s) failed: %s", filepath.Base(archDir), strings.TrimSpace(string(out)))
	}
	return nil
}

func syncRcloneRemote(repoRoot, rcloneRemote string) error {
	if strings.TrimSpace(rcloneRemote) == "" {
		return nil
	}
	remoteBase := strings.TrimRight(rcloneRemote, "/")
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, arch := range []string{"aarch64", "x86_64"} {
		wg.Add(1)
		go func(a string) {
			defer wg.Done()
			src := filepath.Join(repoRoot, a)
			dst := remoteBase + "/" + a + "/"
			out, err := exec.Command("rclone", "sync", "-L", "--transfers", "16", "--checkers", "16", src, dst).CombinedOutput()
			if err != nil {
				errs <- fmt.Errorf("rclone %s failed: %s", a, strings.TrimSpace(string(out)))
			}
		}(arch)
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

func signAndPublishRepo(cfg *Config, pkgs []pkgSpec, passphrase string) (string, error) {
	if len(pkgs) == 0 {
		return "", errors.New("no packages in request")
	}
	if strings.TrimSpace(cfg.RepoRoot) == "" {
		return "", errors.New("REPO_ROOT not configured")
	}
	if err := verifyPackagesUnchanged(pkgs); err != nil {
		return "", err
	}

	defer clearGPGCache(cfg.GPGSignKeygrip)

	sigPaths := make([]string, len(pkgs))
	for i, p := range pkgs {
		sigPath := p.Path + ".sig"
		if err := signSinglePackage(cfg.GPGSignKeyID, p.Path, sigPath, passphrase); err != nil {
			for j := 0; j < i; j++ {
				_ = os.Remove(sigPaths[j])
			}
			return "", err
		}
		sigPaths[i] = sigPath
	}
	clearGPGCache(cfg.GPGSignKeygrip)

	x86Dir := filepath.Join(cfg.RepoRoot, "x86_64")
	armDir := filepath.Join(cfg.RepoRoot, "aarch64")
	if err := os.MkdirAll(x86Dir, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(armDir, 0o755); err != nil {
		return "", err
	}

	touchedX86 := false
	touchedArm := false
	published := make([]string, 0, len(pkgs))

	for i, p := range pkgs {
		sigSrc := sigPaths[i]
		sigName := p.Filename + ".sig"
		switch {
		case p.Arch == "x86_64" || strings.Contains(p.Filename, "-x86_64."):
			if err := moveFile(p.Path, filepath.Join(x86Dir, p.Filename)); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(x86Dir, sigName)); err != nil {
				return "", err
			}
			touchedX86 = true
		case p.Arch == "aarch64" || strings.Contains(p.Filename, "-aarch64."):
			if err := moveFile(p.Path, filepath.Join(armDir, p.Filename)); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(armDir, sigName)); err != nil {
				return "", err
			}
			touchedArm = true
		case p.Arch == "any" || strings.Contains(p.Filename, "-any."):
			if err := moveFile(p.Path, filepath.Join(x86Dir, p.Filename)); err != nil {
				return "", err
			}
			if err := moveFile(sigSrc, filepath.Join(x86Dir, sigName)); err != nil {
				return "", err
			}
			_ = os.Remove(filepath.Join(armDir, p.Filename))
			_ = os.Remove(filepath.Join(armDir, sigName))
			if err := os.Symlink(filepath.Join("..", "x86_64", p.Filename), filepath.Join(armDir, p.Filename)); err != nil {
				return "", err
			}
			if err := os.Symlink(filepath.Join("..", "x86_64", sigName), filepath.Join(armDir, sigName)); err != nil {
				return "", err
			}
			touchedX86 = true
			touchedArm = true
		default:
			return "", fmt.Errorf("unsupported package arch %q for %s", p.Arch, p.Filename)
		}
		published = append(published, fmt.Sprintf("%s %s (%s)", p.PkgName, p.PkgVer, p.Arch))
	}

	if touchedArm {
		if err := runRepoAdd(armDir, cfg.RepoDBName); err != nil {
			return "", err
		}
	}
	if touchedX86 {
		if err := runRepoAdd(x86Dir, cfg.RepoDBName); err != nil {
			return "", err
		}
	}
	if err := syncRcloneRemote(cfg.RepoRoot, cfg.RcloneRemote); err != nil {
		return "", err
	}

	return fmt.Sprintf("Published %d package(s): %s", len(published), strings.Join(published, ", ")), nil
}
