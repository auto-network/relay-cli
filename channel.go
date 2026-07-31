package relayread

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	HandshakeDomain = "autonomy.network.channel.handshake.v1\n"
	CertDomain      = "autonomy.idkit.cert.v1\n"
	KeysInfo        = "autonomy.network.channel.keys.v1"
	ChunkSize       = 128 * 1024
	MaxMessageSize  = 64 * 1024 * 1024
)

var ErrProtocol = errors.New("relay channel protocol error")

type cert struct {
	V         int      `json:"v"`
	ChildPub  string   `json:"child_pub"`
	NotAfter  int64    `json:"not_after"`
	NotBefore int64    `json:"not_before"`
	Org       string   `json:"org"`
	Scope     []string `json:"scope"`
	Sig       string   `json:"sig"`
	Parent    *cert    `json:"parent_cert,omitempty"`
	Subject   struct {
		ID   string `json:"id"`
		Kind string `json:"kind"`
	} `json:"subject"`
}
type hello struct {
	V      int    `json:"v"`
	EphPub string `json:"eph_pub"`
	Cert   string `json:"cert"`
	Sig    string `json:"sig"`
}

func canonical(v any) ([]byte, error) {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	raw := []byte(strings.TrimSuffix(b.String(), "\n"))
	return raw, nil
}
func decodeHex(s string, n int) ([]byte, error) {
	if len(s) != n*2 || strings.ToLower(s) != s {
		return nil, ErrProtocol
	}
	b, e := hex.DecodeString(s)
	return b, e
}
func pub(s string) (ed25519.PublicKey, error) {
	b, e := decodeHex(s, 32)
	if e != nil {
		return nil, e
	}
	return ed25519.PublicKey(b), nil
}

func certMap(c cert) map[string]any {
	m := map[string]any{"child_pub": c.ChildPub, "not_after": c.NotAfter, "not_before": c.NotBefore, "org": c.Org, "scope": c.Scope, "sig": c.Sig, "subject": c.Subject, "v": c.V}
	if c.Parent != nil {
		m["parent_cert"] = certMap(*c.Parent)
	}
	return m
}
func certPayload(c cert) map[string]any {
	m := map[string]any{"child_pub": c.ChildPub, "not_after": c.NotAfter, "not_before": c.NotBefore, "org": c.Org, "scope": c.Scope, "subject": c.Subject, "v": c.V}
	if c.Parent != nil {
		m["parent_cert"] = certMap(*c.Parent)
	}
	return m
}
func verifyCert(c cert, root string, org string, now int64, scope string, seen map[string]bool) error {
	if c.V != 1 || c.Org != org || c.ChildPub == "" || c.NotBefore > now || now > c.NotAfter || seen[c.ChildPub] {
		return ErrProtocol
	}
	seen[c.ChildPub] = true
	if c.NotAfter <= c.NotBefore {
		return ErrProtocol
	}
	if c.Sig == "" {
		return ErrProtocol
	}
	signer, e := pub(root)
	if c.Parent != nil {
		signer, e = pub(c.Parent.ChildPub)
	}
	if e != nil {
		return e
	}
	raw, e := canonical(certPayload(c))
	if e != nil {
		return e
	}
	signed := append([]byte(CertDomain), raw...)
	sig, e := decodeHex(c.Sig, 64)
	if e != nil || !ed25519.Verify(signer, signed, sig) {
		return ErrProtocol
	}
	if c.Parent != nil {
		if c.NotBefore < c.Parent.NotBefore || c.NotAfter >= c.Parent.NotAfter {
			return ErrProtocol
		}
		if len(c.Scope) >= len(c.Parent.Scope) {
			return ErrProtocol
		}
		if err := verifyCert(*c.Parent, root, org, now, scope, seen); err != nil {
			return err
		}
		for _, childScope := range c.Scope {
			found := false
			for _, parentScope := range c.Parent.Scope {
				if childScope == parentScope {
					found = true
				}
			}
			if !found {
				return ErrProtocol
			}
		}
	}
	for _, s := range c.Scope {
		if s == scope {
			return nil
		}
	}
	return ErrProtocol
}

func VerifyServerHello(raw []byte, root, org, token, clientEph string, now time.Time) (server string, transcript []byte, err error) {
	var h hello
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&h) != nil || h.V != 1 || h.EphPub == "" || h.Cert == "" || h.Sig == "" {
		return "", nil, ErrProtocol
	}
	if _, err = decodeHex(h.EphPub, 32); err != nil {
		return
	}
	var c cert
	if json.Unmarshal([]byte(h.Cert), &c) != nil {
		return "", nil, ErrProtocol
	}
	canon, e := canonical(certMap(c))
	if e != nil || string(canon) != h.Cert {
		return "", nil, ErrProtocol
	}
	if _, err = pub(root); err != nil {
		return "", nil, err
	}
	leaf, e := pub(c.ChildPub)
	if e != nil {
		return "", nil, e
	}
	if err = verifyCert(c, root, org, now.Unix(), "tunnel:serve", map[string]bool{}); err != nil {
		return "", nil, err
	}
	payload := map[string]any{"client_eph": clientEph, "org": org, "server_eph": h.EphPub, "token": token, "v": 1}
	p, _ := canonical(payload)
	signed := append([]byte(HandshakeDomain), p...)
	sig, e := decodeHex(h.Sig, 64)
	if e != nil || !ed25519.Verify(leaf, signed, sig) {
		return "", nil, ErrProtocol
	}
	tm := map[string]any{"cert": h.Cert, "client_eph": clientEph, "org": org, "server_eph": h.EphPub, "token": token, "v": 1}
	t, _ := canonical(tm)
	sum := sha256.Sum256(append([]byte(HandshakeDomain), t...))
	return h.EphPub, sum[:], nil
}

type Crypto struct {
	send, recv                   cipher.AEAD
	transcript, sendDir, recvDir []byte
	sendSeq, recvSeq             uint64
	incoming                     int
}

func NewClient(priv *ecdh.PrivateKey, server string, transcript []byte) (*Crypto, error) {
	sp, e := decodeHex(server, 32)
	if e != nil {
		return nil, e
	}
	pub, e := ecdh.X25519().NewPublicKey(sp)
	if e != nil {
		return nil, e
	}
	shared, e := priv.ECDH(pub)
	if e != nil {
		return nil, e
	}
	okm, e := hkdf.Key(sha256.New, shared, transcript, KeysInfo, 64)
	if e != nil {
		return nil, e
	}
	a, e := aes.NewCipher(okm[:32])
	if e != nil {
		return nil, e
	}
	b, e := aes.NewCipher(okm[32:])
	if e != nil {
		return nil, e
	}
	sa, _ := cipher.NewGCM(a)
	rb, _ := cipher.NewGCM(b)
	return &Crypto{send: sa, recv: rb, transcript: transcript, sendDir: []byte{'c', '2', 's', 0}, recvDir: []byte{'s', '2', 'c', 0}}, nil
}
func (c *Crypto) Open(record []byte) (chunk []byte, msgEnd, streamFinal bool, err error) {
	if len(record) < 8+c.recv.Overhead()+1 {
		return nil, false, false, ErrProtocol
	}
	seq := record[:8]
	var n uint64
	for _, b := range seq {
		n = n<<8 | uint64(b)
	}
	if n != c.recvSeq {
		return nil, false, false, ErrProtocol
	}
	aad := append(append(append([]byte{}, c.transcript...), c.recvDir...), seq...)
	nonce := append(append([]byte{}, c.recvDir...), seq...)
	p, e := c.recv.Open(nil, nonce, record[8:], aad)
	if e != nil {
		return nil, false, false, ErrProtocol
	}
	c.recvSeq++
	if len(p) < 1 || p[0]&^byte(3) != 0 {
		return nil, false, false, ErrProtocol
	}
	chunk = p[1:]
	c.incoming += len(chunk)
	if c.incoming > MaxMessageSize {
		return nil, false, false, ErrProtocol
	}
	streamFinal = p[0]&1 != 0
	msgEnd = p[0]&3 != 0
	if msgEnd {
		c.incoming = 0
	}
	return chunk, msgEnd, streamFinal, nil
}
func (c *Crypto) Seal(msg []byte, final bool) ([][]byte, error) {
	if len(msg) > MaxMessageSize || c.sendSeq >= 1<<63 {
		return nil, ErrProtocol
	}
	var out [][]byte
	for off := 0; ; off += ChunkSize {
		if c.sendSeq >= 1<<63 {
			return nil, ErrProtocol
		}
		end := off + ChunkSize
		if end > len(msg) {
			end = len(msg)
		}
		flags := byte(0)
		if end == len(msg) {
			flags = 2
			if final {
				flags = 3
			}
		}
		seq := make([]byte, 8)
		n := c.sendSeq
		for i := 7; i >= 0; i-- {
			seq[i] = byte(n)
			n >>= 8
		}
		c.sendSeq++
		aad := append(append(append([]byte{}, c.transcript...), c.sendDir...), seq...)
		nonce := append(append([]byte{}, c.sendDir...), seq...)
		p := append([]byte{flags}, msg[off:end]...)
		out = append(out, append(seq, c.send.Seal(nil, nonce, p, aad)...))
		if end == len(msg) {
			return out, nil
		}
	}
}

func (c *Crypto) String() string { return fmt.Sprintf("relay channel seq=%d", c.recvSeq) }
