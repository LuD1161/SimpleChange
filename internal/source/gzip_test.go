package source

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"
)

func syntheticTrailGzip(records int) ([]byte, [32]byte, int) {
	var raw bytes.Buffer
	for i := 0; i < records; i++ {
		fmt.Fprintf(&raw, `{"eventVersion":"1.08","eventTime":"2026-12-31T23:59:59Z","eventSource":"ec2.amazonaws.com","eventName":"DescribeInstances","readOnly":true,"sourceIPAddress":"10.20.%d.%d","requestID":"%08x-%08x","userAgent":"aws-sdk-go/1.37.2"}`,
			(i/254)%256, i%254+1, i*2654435761, i*2246822519)
		raw.WriteByte('\n')
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	if _, err := zw.Write(raw.Bytes()); err != nil {
		panic(err)
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return out.Bytes(), sha256.Sum256(raw.Bytes()), raw.Len()
}

func TestDecodeGzipMatchesStandard(t *testing.T) {
	compressed, want, _ := syntheticTrailGzip(1000)
	standard, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	wantBytes, err := io.ReadAll(standard)
	if err != nil {
		t.Fatal(err)
	}
	if err := standard.Close(); err != nil {
		t.Fatal(err)
	}
	gotReader, release, err := (Input{Compression: Gzip}).Decode(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, err := io.ReadAll(gotReader)
	release()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, wantBytes) || sha256.Sum256(gotBytes) != want {
		t.Fatal("klauspost gzip output differs from standard gzip")
	}
}

func benchmarkGzipDecode(b *testing.B, decode func(io.Reader) (io.Reader, func(), error), compressed []byte, rawSize int) {
	b.SetBytes(int64(rawSize))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r, release, err := decode(bytes.NewReader(compressed))
		if err != nil {
			b.Fatal(err)
		}
		h := sha256.New()
		if _, err := io.Copy(h, r); err != nil {
			b.Fatal(err)
		}
		release()
		var got [32]byte
		copy(got[:], h.Sum(nil))
		if got != benchmarkWant {
			b.Fatal("decoded output hash differs")
		}
	}
}

var benchmarkWant [32]byte

func BenchmarkGzipReader(b *testing.B) {
	compressed, want, rawSize := syntheticTrailGzip(150000)
	benchmarkWant = want
	b.Run("stdlib", func(b *testing.B) {
		benchmarkGzipDecode(b, func(r io.Reader) (io.Reader, func(), error) {
			gz, err := gzip.NewReader(r)
			if err != nil {
				return nil, func() {}, err
			}
			return gz, func() { _ = gz.Close() }, nil
		}, compressed, rawSize)
	})
	b.Run("klauspost", func(b *testing.B) {
		benchmarkGzipDecode(b, func(r io.Reader) (io.Reader, func(), error) {
			return (Input{Compression: Gzip}).Decode(r)
		}, compressed, rawSize)
	})
}
