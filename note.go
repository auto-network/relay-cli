package relayread

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
)

// Attachment is one downloadable attachment described in the note manifest.
// No bytes are carried inline; FetchAttachment streams them on demand.
type Attachment struct {
	Ref       string `json:"ref"`
	Name      string `json:"name"`
	Mime      string `json:"mime"`
	RawSHA256 string `json:"raw_sha256"`
	TotalSize int64  `json:"total_size"`
	Oversize  bool   `json:"oversize"`
}

// Part is an inline note image (part-addressed in the artifact body).
type Part struct {
	Ref   string
	Mime  string
	Bytes []byte
}

// Note is a resolved note artifact: its title, Markdown source, inline image
// parts, and the manifest of downloadable attachments.
type Note struct {
	Title       string
	Markdown    string
	Parts       []Part
	Attachments []Attachment
}

type slice struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

type fetchHeader struct {
	V       int    `json:"v"`
	Status  string `json:"status"`
	Kind    string `json:"kind"`
	Content *struct {
		Title    string `json:"title"`
		Markdown slice  `json:"markdown"`
		Parts    []struct {
			Ref  string `json:"ref"`
			Mime string `json:"mime"`
			slice
		} `json:"parts"`
		Attachments []Attachment `json:"attachments"`
	} `json:"content"`
}

func sliceBody(body []byte, s slice) ([]byte, error) {
	if s.Offset < 0 || s.Length < 0 || s.Offset+s.Length > len(body) {
		return nil, fmt.Errorf("part slice out of bounds")
	}
	return body[s.Offset : s.Offset+s.Length], nil
}

// FetchNote runs the {"op":"fetch","v":1} exchange and parses the resolved note.
// A non-ok status (unavailable) or a non-note kind is a fail-closed error.
func (c *Client) FetchNote(ctx context.Context) (*Note, error) {
	req, err := canonical(map[string]any{"op": "fetch", "v": 1})
	if err != nil {
		return nil, err
	}
	if err := c.sendMessage(ctx, req); err != nil {
		return nil, fmt.Errorf("send fetch: %w", err)
	}
	resp, err := c.recvStreamedMessage(ctx)
	if err != nil {
		return nil, fmt.Errorf("read fetch response: %w", err)
	}
	nl := bytes.IndexByte(resp, '\n')
	if nl < 0 {
		return nil, fmt.Errorf("malformed response: no header line")
	}
	var h fetchHeader
	if err := json.Unmarshal(resp[:nl], &h); err != nil {
		return nil, fmt.Errorf("malformed response header: %w", err)
	}
	if h.Status != "ok" {
		return nil, fmt.Errorf("content unavailable — the link is invalid, expired, revoked, or the target is not served (status %q)", h.Status)
	}
	if h.Kind != "note" {
		return nil, fmt.Errorf("link target is a %q, not a note", h.Kind)
	}
	if h.Content == nil {
		return nil, fmt.Errorf("note response missing content")
	}
	body := resp[nl+1:]
	md, err := sliceBody(body, h.Content.Markdown)
	if err != nil {
		return nil, err
	}
	note := &Note{
		Title:       h.Content.Title,
		Markdown:    string(md),
		Attachments: h.Content.Attachments,
	}
	for _, p := range h.Content.Parts {
		pb, err := sliceBody(body, p.slice)
		if err != nil {
			return nil, err
		}
		note.Parts = append(note.Parts, Part{Ref: p.Ref, Mime: p.Mime, Bytes: pb})
	}
	return note, nil
}
