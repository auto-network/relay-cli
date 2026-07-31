package relayread

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// The frozen cross-language channel fixture (auto-25pky) is the single source of
// truth that Python (test_channel_vectors.py), the browser bootloader
// (test_channel_vectors_browser.py), and this Go client all validate against.
// Resolve it from THIS file so the gate is repo-portable.
func fixturePath(t *testing.T) string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller unavailable")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "testdata", "channel_v1.json"))
}

type fxHS struct {
	Name, Org, Token string
	Now              int64
	Root             struct {
		PublicHex string `json:"public_hex"`
	} `json:"root"`
	ClientPrivateHex   string `json:"client_private_hex"`
	ClientPublicHex    string `json:"client_public_hex"`
	ServerPublicHex    string `json:"server_public_hex"`
	ServerHelloUTF8Hex string `json:"server_hello_utf8_hex"`
	TranscriptHashHex  string `json:"transcript_hash_hex"`
	KeyC2SHex          string `json:"key_c2s_hex"`
	KeyS2CHex          string `json:"key_s2c_hex"`
}
type fxRec struct {
	Name, Handshake, Direction string
	Sequence                   uint64
	Flags                      int
	ChunkHex                   string `json:"chunk_hex"`
	WireRecordHex              string `json:"wire_record_hex"`
}
type fxStep struct {
	Sender        string
	MessageHex    string   `json:"message_hex"`
	StartSequence uint64   `json:"start_sequence"`
	RecordsHex    []string `json:"records_hex"`
}
type fxStream struct {
	Name, Handshake string
	Steps           []fxStep
}
type fxNeg struct {
	Name, Stage   string
	ExpectedError string          `json:"expected_error"`
	Input         json.RawMessage `json:"input"`
}
type fixture struct {
	Schema        string     `json:"schema"`
	Handshakes    []fxHS     `json:"handshakes"`
	Records       []fxRec    `json:"records"`
	Streams       []fxStream `json:"streams"`
	NegativeCases []fxNeg    `json:"negative_cases"`
}

func mustHex(t *testing.T, s string) []byte {
	b, e := hex.DecodeString(s)
	if e != nil {
		t.Fatalf("hex: %v", e)
	}
	return b
}

func clientCrypto(t *testing.T, hs fxHS) *Crypto {
	priv, e := ecdh.X25519().NewPrivateKey(mustHex(t, hs.ClientPrivateHex))
	if e != nil {
		t.Fatalf("priv: %v", e)
	}
	c, e := NewClient(priv, hs.ServerPublicHex, mustHex(t, hs.TranscriptHashHex))
	if e != nil {
		t.Fatalf("NewClient: %v", e)
	}
	return c
}

func dirBytes(dir string) []byte {
	if dir == "c2s" {
		return []byte{'c', '2', 's', 0}
	}
	return []byte{'s', '2', 'c', 0}
}

// recvOnly / sendOnly build a direction-configured Crypto directly, so the
// negative vectors (which pin raw keys / directions / sequences) can drive
// Open and Seal without a full handshake.
func recvOnly(t *testing.T, keyHex, transcriptHex, dir string, seq uint64) *Crypto {
	blk, e := aes.NewCipher(mustHex(t, keyHex))
	if e != nil {
		t.Fatalf("aes: %v", e)
	}
	g, e := cipher.NewGCM(blk)
	if e != nil {
		t.Fatalf("gcm: %v", e)
	}
	return &Crypto{recv: g, transcript: mustHex(t, transcriptHex), recvDir: dirBytes(dir), recvSeq: seq}
}

func sendOnly(t *testing.T, keyHex, transcriptHex, dir string, seq uint64) *Crypto {
	blk, e := aes.NewCipher(mustHex(t, keyHex))
	if e != nil {
		t.Fatalf("aes: %v", e)
	}
	g, e := cipher.NewGCM(blk)
	if e != nil {
		t.Fatalf("gcm: %v", e)
	}
	return &Crypto{send: g, transcript: mustHex(t, transcriptHex), sendDir: dirBytes(dir), sendSeq: seq}
}

func loadFixture(t *testing.T) fixture {
	raw, e := os.ReadFile(fixturePath(t))
	if e != nil {
		t.Fatalf("read shared channel fixture: %v", e)
	}
	var f fixture
	if e := json.Unmarshal(raw, &f); e != nil {
		t.Fatalf("parse fixture: %v", e)
	}
	if f.Schema != "autonomy.network.channel.vectors.v1" {
		t.Fatalf("unexpected fixture schema: %q", f.Schema)
	}
	return f
}

// TestConformance is the Go side of the auto-25pky gate: it drives the SHIPPED
// channel crypto (VerifyServerHello + Crypto.Open/Seal) over every vector in the
// frozen fixture — the same bytes Python and the browser validate against.
func TestConformance(t *testing.T) {
	f := loadFixture(t)
	byName := map[string]fxHS{}
	for _, h := range f.Handshakes {
		byName[h.Name] = h
	}

	// 1) positive handshakes: verify + server-eph + transcript match.
	for _, hs := range f.Handshakes {
		srv, tr, err := VerifyServerHello(mustHex(t, hs.ServerHelloUTF8Hex),
			hs.Root.PublicHex, hs.Org, hs.Token, hs.ClientPublicHex, time.Unix(hs.Now, 0))
		if err != nil {
			t.Errorf("handshake %s: VerifyServerHello: %v", hs.Name, err)
			continue
		}
		if srv != hs.ServerPublicHex {
			t.Errorf("handshake %s: server eph mismatch", hs.Name)
		}
		if hex.EncodeToString(tr) != hs.TranscriptHashHex {
			t.Errorf("handshake %s: transcript mismatch", hs.Name)
		}
	}

	// 2) records: the client opens every s2c record to its chunk + flags.
	for _, r := range f.Records {
		if r.Direction != "s2c" {
			continue
		}
		c := clientCrypto(t, byName[r.Handshake])
		c.recvSeq = r.Sequence
		chunk, msgEnd, sf, err := c.Open(mustHex(t, r.WireRecordHex))
		if err != nil {
			t.Errorf("record %s: Open: %v", r.Name, err)
			continue
		}
		if hex.EncodeToString(chunk) != r.ChunkHex {
			t.Errorf("record %s: chunk mismatch", r.Name)
		}
		wantEnd, wantSF := r.Flags&3 != 0, r.Flags&1 != 0
		if msgEnd != wantEnd || sf != wantSF {
			t.Errorf("record %s: flags got end=%v sf=%v want end=%v sf=%v", r.Name, msgEnd, sf, wantEnd, wantSF)
		}
	}

	// 3) streams: s2c steps reassemble; c2s steps SEAL byte-identical to channel.py.
	for _, st := range f.Streams {
		hs := byName[st.Handshake]
		for _, step := range st.Steps {
			if step.Sender == "server" {
				c := clientCrypto(t, hs)
				c.recvSeq = step.StartSequence
				var msg []byte
				for _, rh := range step.RecordsHex {
					chunk, _, _, err := c.Open(mustHex(t, rh))
					if err != nil {
						t.Errorf("stream %s: Open: %v", st.Name, err)
						break
					}
					msg = append(msg, chunk...)
				}
				if hex.EncodeToString(msg) != step.MessageHex {
					t.Errorf("stream %s: server reassembly mismatch", st.Name)
				}
			} else {
				c := clientCrypto(t, hs)
				c.sendSeq = step.StartSequence
				out, err := c.Seal(mustHex(t, step.MessageHex), true)
				if err != nil {
					t.Errorf("stream %s: Seal: %v", st.Name, err)
					continue
				}
				if len(out) != len(step.RecordsHex) {
					t.Errorf("stream %s: seal count %d != %d", st.Name, len(out), len(step.RecordsHex))
					continue
				}
				for i, rec := range out {
					if hex.EncodeToString(rec) != step.RecordsHex[i] {
						t.Errorf("stream %s: seal record %d not byte-identical to channel.py", st.Name, i)
					}
				}
			}
		}
	}

	// 4) negatives — every case refused at its stage. A couple are gated by a
	// build constant (MaxMessageSize) the public API can't parameterize; those
	// are exercised by the Python suite and skipped here with a log.
	skip := map[string]bool{"message_too_large": true, "seal_message_too_large": true}
	for _, nc := range f.NegativeCases {
		if skip[nc.Name] {
			t.Logf("SKIP %s (%s): gated by MaxMessageSize const; Python covers", nc.Name, nc.ExpectedError)
			continue
		}
		switch nc.Stage {
		case "hello":
			var in struct {
				WireUTF8Hex     string `json:"wire_utf8_hex"`
				RootPublicHex   string `json:"root_public_hex"`
				Org             string `json:"org"`
				Token           string `json:"token"`
				ClientPublicHex string `json:"client_public_hex"`
				Now             int64  `json:"now"`
			}
			if e := json.Unmarshal(nc.Input, &in); e != nil {
				t.Fatalf("neg %s input: %v", nc.Name, e)
			}
			if in.WireUTF8Hex == "" {
				t.Fatalf("neg %s: empty wire (json tag bug)", nc.Name)
			}
			_, _, err := VerifyServerHello(mustHex(t, in.WireUTF8Hex), in.RootPublicHex,
				in.Org, in.Token, in.ClientPublicHex, time.Unix(in.Now, 0))
			if err == nil {
				t.Errorf("negative %s (%s): VerifyServerHello ACCEPTED a bad hello", nc.Name, nc.ExpectedError)
			}
		case "record_open":
			var in struct {
				RecordsHex        []string `json:"records_hex"`
				RecvKeyHex        string   `json:"recv_key_hex"`
				TranscriptHashHex string   `json:"transcript_hash_hex"`
				RecvDirection     string   `json:"recv_direction"`
				StartSequence     uint64   `json:"start_sequence"`
			}
			if e := json.Unmarshal(nc.Input, &in); e != nil {
				t.Fatalf("neg %s input: %v", nc.Name, e)
			}
			c := recvOnly(t, in.RecvKeyHex, in.TranscriptHashHex, in.RecvDirection, in.StartSequence)
			var err error
			for _, rh := range in.RecordsHex {
				if _, _, _, err = c.Open(mustHex(t, rh)); err != nil {
					break
				}
			}
			if err == nil {
				t.Errorf("negative %s (%s): Open ACCEPTED a bad record", nc.Name, nc.ExpectedError)
			}
		case "record_seal":
			var in struct {
				MessagesHex       []string `json:"messages_hex"`
				SendKeyHex        string   `json:"send_key_hex"`
				TranscriptHashHex string   `json:"transcript_hash_hex"`
				SendDirection     string   `json:"send_direction"`
				StartSequence     uint64   `json:"start_sequence"`
			}
			if e := json.Unmarshal(nc.Input, &in); e != nil {
				t.Fatalf("neg %s input: %v", nc.Name, e)
			}
			c := sendOnly(t, in.SendKeyHex, in.TranscriptHashHex, in.SendDirection, in.StartSequence)
			var err error
			for _, mh := range in.MessagesHex {
				if _, err = c.Seal(mustHex(t, mh), true); err != nil {
					break
				}
			}
			if err == nil {
				t.Errorf("negative %s (%s): Seal ACCEPTED a bad message", nc.Name, nc.ExpectedError)
			}
		default:
			t.Fatalf("negative %s: unhandled stage %q", nc.Name, nc.Stage)
		}
	}
}
