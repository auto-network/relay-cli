// Command autonet-read is a dependency-light CLI that reads an auto.network
// share link: it fetches the envelope over HTTPS, opens the end-to-end channel
// pinned to the org root, and downloads the note (and optionally its
// attachments) over the encrypted tunnel.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	relayread "github.com/auto-network/relay-cli"
)

var linkRE = regexp.MustCompile(`^/l/[0-9a-f]{32}$`)

func main() {
	out := flag.String("out", ".", "output directory")
	noAtt := flag.Bool("no-attachments", false, "do not download attachments")
	overwrite := flag.Bool("overwrite", false, "replace existing output files")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: autonet-read [--out DIR] [--no-attachments] [--overwrite] LINK_URL")
		os.Exit(2)
	}

	base, relay, token, err := parseLink(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid link URL: %v\n", err)
		os.Exit(2)
	}

	if err := run(base, relay, token, *out, *noAtt, *overwrite); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// parseLink validates a share-link URL and returns the HTTPS origin (for the
// envelope), the ws(s) origin (for the channel), and the token.
func parseLink(raw string) (base, relay, token string, err error) {
	u, e := url.Parse(raw)
	if e != nil {
		return "", "", "", e
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", "", fmt.Errorf("link must carry no userinfo, query, or fragment")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("scheme must be http or https")
	}
	if !linkRE.MatchString(u.Path) {
		return "", "", "", fmt.Errorf("path must be /l/<32-hex-token>")
	}
	host := strings.ToLower(u.Host)
	token = strings.TrimPrefix(u.Path, "/l/")
	base = u.Scheme + "://" + host
	wsScheme := map[string]string{"http": "ws", "https": "wss"}[u.Scheme]
	relay = wsScheme + "://" + host
	return base, relay, token, nil
}

func run(base, relay, token, outDir string, noAtt, overwrite bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	fmt.Fprintf(os.Stderr, "• fetching envelope from %s …\n", base)
	env, err := relayread.FetchEnvelope(ctx, base, token)
	if err != nil {
		return err
	}
	if env.TargetType != "note" {
		return fmt.Errorf("link target is a %q, not a note (this client reads notes)", env.TargetType)
	}
	fmt.Fprintf(os.Stderr, "• opening encrypted channel (org %s, pinned to root %s…) …\n", env.Org, env.RootPub[:16])
	client, err := relayread.Dial(ctx, relayread.DialOptions{
		RelayURL: relay, Token: token, RootPub: env.RootPub, Org: env.Org,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	fmt.Fprintln(os.Stderr, "• fetching note …")
	note, err := client.FetchNote(ctx)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	// Output contract (auto-64fht): note.md is the served Markdown byte-for-byte,
	// cid:<ref> destinations retained, never parsed or rewritten.
	mdPath := filepath.Join(outDir, "note.md")
	if err := writeFile(mdPath, []byte(note.Markdown), overwrite); err != nil {
		return err
	}
	fmt.Printf("✓ note: %q\n", note.Title)
	fmt.Printf("  saved markdown → %s (%d bytes)\n", mdPath, len(note.Markdown))

	// Inline parts are content-addressed: inline/<sha256(bytes)><suffix> from a
	// closed MIME table — no ref or MIME text ever enters a pathname.
	if len(note.Parts) > 0 {
		if err := os.MkdirAll(filepath.Join(outDir, "inline"), 0o755); err != nil {
			return err
		}
	}
	for _, p := range note.Parts {
		sum := sha256.Sum256(p.Bytes)
		name := hex.EncodeToString(sum[:]) + suffixForMIME(p.Mime)
		ip := filepath.Join(outDir, "inline", name)
		if err := writeFile(ip, p.Bytes, overwrite); err != nil {
			return err
		}
		fmt.Printf("  saved inline part → %s (%d bytes)\n", ip, len(p.Bytes))
	}

	if len(note.Attachments) == 0 {
		fmt.Println("  no attachments")
		return nil
	}
	fmt.Printf("  %d attachment(s):\n", len(note.Attachments))
	for _, a := range note.Attachments {
		flag := ""
		if a.Oversize {
			flag = " (oversize — not downloadable)"
		}
		fmt.Printf("    - %s  %s  %d bytes%s\n", a.Name, a.Mime, a.TotalSize, flag)
	}
	if noAtt {
		fmt.Fprintln(os.Stderr, "• skipping attachment download (--no-attachments)")
		return nil
	}
	for _, a := range note.Attachments {
		if a.Oversize {
			fmt.Fprintf(os.Stderr, "• skipping oversize attachment %q\n", a.Name)
			continue
		}
		fmt.Fprintf(os.Stderr, "• downloading %q …\n", a.Name)
		dest := filepath.Join(outDir, safeName(a.Name, a.Ref))
		n, err := client.DownloadAttachment(ctx, a, dest, overwrite)
		if err != nil {
			return fmt.Errorf("download %q: %w", a.Name, err)
		}
		fmt.Printf("  saved attachment → %s (%d bytes, sha256 verified)\n", dest, n)
	}
	return nil
}

var slugRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slug(s string) string {
	s = slugRE.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "note"
	}
	return s
}

// safeName keeps the attachment's own filename when it is a safe basename,
// else falls back to the ref — never a path that escapes the output dir.
func safeName(name, ref string) string {
	base := filepath.Base(name)
	if name == "" || base != name || base == "." || base == ".." || strings.ContainsAny(name, `/\`) {
		return slug(ref)
	}
	return name
}

// suffixForMIME is the closed MIME→suffix table from the auto-64fht output
// contract. Anything not listed is .bin — the MIME text itself never appears
// in the filename.
func suffixForMIME(mime string) string {
	switch mime {
	case "image/png":
		return ".png"
	case "image/jpeg":
		return ".jpg"
	case "image/gif":
		return ".gif"
	case "image/webp":
		return ".webp"
	case "image/svg+xml":
		return ".svg"
	case "image/avif":
		return ".avif"
	case "image/bmp":
		return ".bmp"
	case "image/x-icon", "image/vnd.microsoft.icon":
		return ".ico"
	default:
		return ".bin"
	}
}

func writeFile(path string, data []byte, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (use --overwrite)", path)
		}
	}
	return os.WriteFile(path, data, 0o644)
}
