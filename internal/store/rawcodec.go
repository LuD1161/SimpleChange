package store

import (
	"bytes"
	"compress/flate"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// rawDict primes the compressor with the text CloudTrail records share, so a
// single 2 KB record compresses well on its own. It is part of the stored
// format: changing a byte makes every stored record unreadable. A new
// dictionary needs a new file and a new first byte (rawCodecV1).
//
//go:embed rawdict_v1.txt
var rawDict []byte

// rawCodecV1 is the first byte of a compressed record: DEFLATE with rawDict.
const rawCodecV1 = 1

// maxRawBytes bounds a decompressed record, far above the largest one kept
// (rules.DefaultRawMaxBytes), so a damaged database cannot exhaust memory.
const maxRawBytes = 16 << 20

// BestSpeed cuts per-record compression CPU sharply while the shared rawDict
// keeps blobs small; the stored format (first byte + DEFLATE stream) and the
// dictionary are unchanged, so records written at any level stay readable.
var rawWriters = sync.Pool{New: func() any {
	w, err := flate.NewWriterDict(io.Discard, flate.BestSpeed, rawDict)
	if err != nil { // only an invalid level fails, and it is a constant
		panic(err)
	}
	return w
}}

// CompressRaw is a raw record as the database stores keep it. Writing to
// memory cannot fail, so neither can this.
func CompressRaw(rec []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(rec)/3 + 16)
	out.WriteByte(rawCodecV1)
	w := rawWriters.Get().(*flate.Writer)
	defer rawWriters.Put(w)
	w.Reset(&out)
	_, _ = w.Write(rec)
	_ = w.Close()
	return out.Bytes()
}

// DecompressRaw reverses CompressRaw.
func DecompressRaw(z []byte) ([]byte, error) {
	if len(z) == 0 || z[0] != rawCodecV1 {
		return nil, errors.New("store: raw record in a format this version does not know: update simple-change")
	}
	r := flate.NewReaderDict(bytes.NewReader(z[1:]), rawDict)
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, maxRawBytes+1))
	if err != nil {
		return nil, fmt.Errorf("store: decompress raw record: %w", err)
	}
	if len(out) > maxRawBytes {
		return nil, fmt.Errorf("store: raw record over %d bytes", maxRawBytes)
	}
	return out, nil
}

// StoredRaw is the record of a database row: z when the row has one, else
// the plain text rows held before records were compressed.
func StoredRaw(plain string, z []byte) (json.RawMessage, error) {
	if z == nil {
		return json.RawMessage(plain), nil
	}
	return DecompressRaw(z)
}
