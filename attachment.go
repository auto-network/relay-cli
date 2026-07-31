package relayread

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
)

// Attachment wire protocol v1 (frozen; note 072cd1af): the client requests one
// 8 MiB window at a time; the server streams 1 MiB body frames
// u64_be(offset)||u8(flags)||chunk, the last frame of a window flagged
// LAST_IN_WINDOW and the final frame of the whole object also EOF.
const (
	attChunk        = 1 << 20 // 1 MiB
	attWindow       = 8 << 20 // 8 MiB
	attLastInWindow = 0x01
	attEOF          = 0x02
	attKnownFlags   = attLastInWindow | attEOF
)

// DownloadAttachment streams one attachment to dest over the channel, verifying
// the reconstructed bytes against the manifest's raw_sha256. Returns the number
// of bytes written. Fails closed on any framing anomaly or hash mismatch.
func (c *Client) DownloadAttachment(ctx context.Context, a Attachment, dest string, overwrite bool) (int64, error) {
	if a.Oversize {
		return 0, fmt.Errorf("attachment is oversize and not downloadable")
	}
	if !overwrite {
		if _, err := os.Stat(dest); err == nil {
			return 0, fmt.Errorf("%s already exists (use --overwrite)", dest)
		}
	}
	f, err := os.Create(dest)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	h := sha256.New()
	var expected int64
	total := a.TotalSize
	for {
		start := expected
		limit := start + attWindow
		if limit > total {
			limit = total
		}
		req, err := canonical(map[string]any{
			"v": 1, "op": "attachment.fetch", "ref": a.Ref, "offset": start, "length": attWindow,
		})
		if err != nil {
			return expected, err
		}
		if err := c.sendMessage(ctx, req); err != nil {
			return expected, fmt.Errorf("request window at %d: %w", start, err)
		}
		windowDone := false
		for !windowDone {
			msg, _, err := c.recvMessage(ctx)
			if err != nil {
				return expected, err
			}
			if len(msg) > 0 && msg[0] == '{' {
				return expected, fmt.Errorf("attachment refused: %s", string(msg))
			}
			if len(msg) < 9 {
				return expected, fmt.Errorf("body frame too short")
			}
			offset := int64(binary.BigEndian.Uint64(msg[:8]))
			flags := msg[8]
			chunk := msg[9:]
			if flags&^attKnownFlags != 0 {
				return expected, fmt.Errorf("unknown body flags 0x%02x", flags)
			}
			if offset != expected {
				return expected, fmt.Errorf("non-contiguous frame: got offset %d, want %d", offset, expected)
			}
			if int64(len(chunk)) > attChunk {
				return expected, fmt.Errorf("body chunk exceeds 1 MiB")
			}
			end := offset + int64(len(chunk))
			if end > limit {
				return expected, fmt.Errorf("frame exceeds requested window")
			}
			last := flags&attLastInWindow != 0
			eof := flags&attEOF != 0
			if last != (end == limit) {
				return expected, fmt.Errorf("LAST_IN_WINDOW does not match window end")
			}
			if eof != (end == total) {
				return expected, fmt.Errorf("EOF does not match total_size")
			}
			if eof && !last {
				return expected, fmt.Errorf("EOF without LAST_IN_WINDOW")
			}
			if _, err := f.WriteAt(chunk, offset); err != nil {
				return expected, err
			}
			h.Write(chunk)
			expected = end
			if last {
				windowDone = true
			}
			if eof {
				if got := hex.EncodeToString(h.Sum(nil)); got != a.RawSHA256 {
					return expected, fmt.Errorf("sha256 mismatch: got %s, want %s", got, a.RawSHA256)
				}
				return expected, nil
			}
		}
	}
}
