package relayread

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// HandshakeVersion is the channel handshake protocol version (matches channel.py).
const HandshakeVersion = 1

// readLimit bounds a single inbound WebSocket frame. The note viewer artifact is
// capped server-side well under this; attachment windows arrive as many small
// records, so no single frame approaches it.
const readLimit = 1 << 22 // 4 MiB

// Envelope is the pre-channel binding fetched over HTTPS from
// GET {base}/v1/links/{token}/envelope. root_pub is the pin (I5): it is
// established before any channel byte flows, so a compromised relay cannot
// substitute a key.
type Envelope struct {
	Org        string `json:"org"`
	TargetUUID string `json:"target_uuid"`
	TargetType string `json:"target_type"`
	RootPub    string `json:"root_pub"`
	Meta       struct {
		Label string `json:"label"`
		TTL   int64  `json:"ttl"`
	} `json:"meta"`
	Endpoints []string `json:"endpoints"`
}

// httpClient returns an HTTP client. TLS verification is always on: the
// root_pub pin is fetched over this transport before any channel byte, so
// trusting it is what makes the pin sound — skipping verification would let a
// network attacker substitute the pin and serve forged content.
func httpClient() *http.Client {
	return &http.Client{Transport: &http.Transport{}, Timeout: 30 * time.Second}
}

// FetchEnvelope retrieves the link's binding over HTTPS. baseURL is the link
// origin (e.g. https://relay.auto.network).
func FetchEnvelope(ctx context.Context, baseURL, token string) (*Envelope, error) {
	url := fmt.Sprintf("%s/v1/links/%s/envelope", strings.TrimRight(baseURL, "/"), token)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch envelope: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("link not found — it is invalid, expired, or was revoked (HTTP 404)")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("envelope fetch failed: HTTP %d", resp.StatusCode)
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("malformed envelope: %w", err)
	}
	if env.Org == "" || env.RootPub == "" {
		return nil, fmt.Errorf("envelope missing org/root_pub — cannot pin the channel")
	}
	return &env, nil
}

// Client is an established viewer channel over the relay tunnel.
type Client struct {
	conn   *websocket.Conn
	crypto *Crypto
}

// DialOptions parameterizes the channel dial. RelayURL is the ws(s):// origin;
// RootPub/Org come from the envelope; Token identifies the link.
type DialOptions struct {
	RelayURL string
	Token    string
	RootPub  string
	Org      string
	Now      time.Time
}

// Dial opens the WebSocket, runs the X25519 handshake pinned to RootPub, and
// returns a ready channel. It never trusts the relay: the SERVER_HELLO must
// chain to RootPub with tunnel:serve scope or the dial fails closed.
func Dial(ctx context.Context, opt DialOptions) (*Client, error) {
	wsURL := fmt.Sprintf("%s/v1/links/%s/channel", strings.TrimRight(opt.RelayURL, "/"), opt.Token)
	dopts := &websocket.DialOptions{HTTPClient: httpClient()}
	conn, _, err := websocket.Dial(ctx, wsURL, dopts)
	if err != nil {
		return nil, fmt.Errorf("relay connect: %w", err)
	}
	conn.SetReadLimit(readLimit)

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		conn.Close(websocket.StatusInternalError, "keygen")
		return nil, err
	}
	clientEph := hex.EncodeToString(ephPriv.PublicKey().Bytes())
	hello, err := canonical(map[string]any{"v": HandshakeVersion, "eph_pub": clientEph})
	if err != nil {
		conn.Close(websocket.StatusInternalError, "hello")
		return nil, err
	}
	if err := conn.Write(ctx, websocket.MessageBinary, hello); err != nil {
		conn.Close(websocket.StatusInternalError, "hello send")
		return nil, fmt.Errorf("send client hello: %w", err)
	}
	typ, serverHello, err := conn.Read(ctx)
	if err != nil {
		conn.Close(websocket.StatusInternalError, "hello recv")
		return nil, fmt.Errorf("read server hello: %w", err)
	}
	if typ != websocket.MessageBinary {
		conn.Close(websocket.StatusProtocolError, "hello type")
		return nil, fmt.Errorf("server hello was not a binary frame")
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	serverEph, transcript, err := VerifyServerHello(serverHello, opt.RootPub, opt.Org, opt.Token, clientEph, now)
	if err != nil {
		conn.Close(websocket.StatusPolicyViolation, "handshake")
		return nil, fmt.Errorf("verify server hello (pin to org root failed): %w", err)
	}
	crypto, err := NewClient(ephPriv, serverEph, transcript)
	if err != nil {
		conn.Close(websocket.StatusInternalError, "keys")
		return nil, err
	}
	return &Client{conn: conn, crypto: crypto}, nil
}

// Close tears down the channel.
func (c *Client) Close() {
	if c.conn != nil {
		c.conn.Close(websocket.StatusNormalClosure, "")
	}
}

// sendMessage seals a message into records and writes them to the tunnel.
func (c *Client) sendMessage(ctx context.Context, data []byte) error {
	records, err := c.crypto.Seal(data, true)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if err := c.conn.Write(ctx, websocket.MessageBinary, rec); err != nil {
			return err
		}
	}
	return nil
}

// recvMessage reads and authenticates records until one message completes
// (MSG_END). Non-binary frames are ignored.
func (c *Client) recvMessage(ctx context.Context) (msg []byte, streamFinal bool, err error) {
	for {
		typ, rec, e := c.conn.Read(ctx)
		if e != nil {
			return nil, false, e
		}
		if typ != websocket.MessageBinary {
			continue
		}
		chunk, msgEnd, sf, e := c.crypto.Open(rec)
		if e != nil {
			return nil, false, e
		}
		msg = append(msg, chunk...)
		if msgEnd {
			return msg, sf, nil
		}
	}
}

// recvStreamedMessage reassembles a response that may span multiple messages,
// returning the full byte string once STREAM_FINAL arrives. The fetch response
// is a single message, but attachment windows stream several.
func (c *Client) recvStreamedMessage(ctx context.Context) ([]byte, error) {
	var out []byte
	for {
		msg, streamFinal, err := c.recvMessage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, msg...)
		if streamFinal {
			return out, nil
		}
	}
}
