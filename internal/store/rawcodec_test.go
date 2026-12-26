package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestRawCodec(t *testing.T) {
	rec := `{"eventVersion":"1.11","userIdentity":{"type":"AssumedRole","accountId":"111111111111"},"sourceIPAddress":"192.0.2.1","userAgent":"aws-cli/2.17.50","requestParameters":{"bucketName":"example-bucket"}}`
	for _, in := range []string{rec, "", "x", strings.Repeat(rec, 200)} {
		z := CompressRaw([]byte(in))
		out, err := DecompressRaw(z)
		if err != nil || string(out) != in {
			t.Errorf("%d bytes: got %d back, %v", len(in), len(out), err)
		}
	}
	if z := CompressRaw([]byte(rec)); len(z) > len(rec)/2 {
		t.Errorf("a %d-byte record compressed to %d: the dictionary does not help", len(rec), len(z))
	}
	z := CompressRaw([]byte(rec))
	for name, bad := range map[string][]byte{"empty": nil, "unknown format": append([]byte{9}, z[1:]...), "cut short": z[:len(z)/2]} {
		if out, err := DecompressRaw(bad); err == nil {
			t.Errorf("%s: read as %q", name, out)
		}
	}
	if _, err := DecompressRaw(CompressRaw(bytes.Repeat([]byte("a"), maxRawBytes+1))); err == nil {
		t.Error("a record over the size limit was read")
	}
}

// A record written before compression is read as it is.
func TestStoredRaw(t *testing.T) {
	if out, err := StoredRaw(`{"a":1}`, nil); err != nil || string(out) != `{"a":1}` {
		t.Errorf("plain: %q %v", out, err)
	}
	if out, err := StoredRaw("", CompressRaw([]byte(`{"a":2}`))); err != nil || string(out) != `{"a":2}` {
		t.Errorf("compressed: %q %v", out, err)
	}
}

// Every stored record needs the dictionary it was written with, so the file
// must never change; a new one gets a new format byte.
func TestRawDictIsFrozen(t *testing.T) {
	sum := sha256.Sum256(rawDict)
	if got := hex.EncodeToString(sum[:]); got != "1ead8da146b3ca68c35ecd5f6ae13650922b9fce358f2cdb6cb71013c35e41fc" {
		t.Errorf("rawdict_v1.txt changed (%s): stored records can no longer be read", got)
	}
}
