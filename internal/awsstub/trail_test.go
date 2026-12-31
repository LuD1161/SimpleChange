package awsstub

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func s3Request(target, auth string) *http.Request {
	r := httptest.NewRequest("GET", target, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	return r
}

func s3Auth(key, region string) string {
	return "AWS4-HMAC-SHA256 Credential=" + key + "/20260101/" + region + "/s3/aws4_request, SignedHeaders=host, Signature=x"
}

func TestTrailStub(t *testing.T) {
	s := New()
	s.AddTrail(Trail{Name: "org-trail", ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail",
		Bucket: "example-logs", Prefix: "AWSLogs/", HomeRegion: "us-east-1", Organization: true, MultiRegion: true})
	s.AddTrail(Trail{Name: "single", ARN: "arn:aws:cloudtrail:us-west-2:111111111111:trail/single", Bucket: "example-single", HomeRegion: "us-west-2"})
	// describeTrails reports every trail with its bucket, prefix and flags.
	rec := httptest.NewRecorder()
	s.describeTrails(rec)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-amz-json-1.1" {
		t.Fatalf("describeTrails: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var desc struct {
		TrailList []struct {
			Name, TrailARN, S3BucketName, S3KeyPrefix, HomeRegion string
			IsOrganizationTrail, IsMultiRegionTrail               bool
		} `json:"trailList"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &desc); err != nil {
		t.Fatal(err)
	}
	if len(desc.TrailList) != 2 || desc.TrailList[0].Name != "org-trail" || !desc.TrailList[0].IsOrganizationTrail ||
		desc.TrailList[0].S3KeyPrefix != "AWSLogs/" || desc.TrailList[1].S3BucketName != "example-single" {
		t.Errorf("trails = %+v", desc.TrailList)
	}

	// PutObject makes its bucket in the given region; DenyBucket denies a bucket.
	s.PutObject("bucket-a", "us-west-2", "a/one.txt", []byte("one"))
	s.PutObject("bucket-a", "us-west-2", "a/two.txt", []byte("two"))
	s.PutObject("bucket-a", "us-west-2", "a b.txt", []byte("space"))
	s.PutObject("bucket-a", "us-west-2", "b/three.txt", []byte("three"))
	s.PutObject("denied", "us-west-2", "k", []byte("x"))
	s.DenyBucket("denied", "us-west-2")

	auth := s3Auth("AKIASTUBKEY00000001", "us-west-2")
	// GetObject returns the body; a missing key is 404 and a missing bucket 404 NoSuchBucket.
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a/a%20b.txt", auth))
	if rec.Code != http.StatusOK || rec.Body.String() != "space" {
		t.Errorf("GetObject: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a/missing", auth))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "NoSuchKey") {
		t.Errorf("missing key: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/no-such-bucket/key", auth))
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "NoSuchBucket") {
		t.Errorf("missing bucket: %d %s", rec.Code, rec.Body.String())
	}
	// A request signed for another region is redirected to the bucket's region.
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a/a/one.txt", s3Auth("AKIASTUBKEY00000001", "us-east-1")))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("X-Amz-Bucket-Region") != "us-west-2" ||
		!strings.Contains(rec.Body.String(), "PermanentRedirect") {
		t.Errorf("wrong region: %d %q %s", rec.Code, rec.Header().Get("X-Amz-Bucket-Region"), rec.Body.String())
	}
	// A denied bucket is 403 AccessDenied.
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/denied/k", auth))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "AccessDenied") {
		t.Errorf("denied: %d %s", rec.Code, rec.Body.String())
	}

	// ListObjectsV2 pages by max-keys with continuation tokens.
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a?list-type=2&max-keys=2", auth))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/xml" ||
		!strings.Contains(body, "<KeyCount>2</KeyCount>") || !strings.Contains(body, "<IsTruncated>true</IsTruncated>") ||
		!strings.Contains(body, "<NextContinuationToken>2</NextContinuationToken>") {
		t.Errorf("list page 1: %d %s", rec.Code, body)
	}
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a?list-type=2&max-keys=2&continuation-token=2", auth))
	body = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "<KeyCount>2</KeyCount>") || !strings.Contains(body, "<IsTruncated>false</IsTruncated>") {
		t.Errorf("list page 2: %d %s", rec.Code, body)
	}
	// A delimiter rolls nested keys into common prefixes.
	rec = httptest.NewRecorder()
	s.s3(rec, s3Request("http://stub/bucket-a?list-type=2&delimiter=/", auth))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<CommonPrefixes>") || !strings.Contains(rec.Body.String(), "<Prefix>a/</Prefix>") {
		t.Errorf("delimited list: %d %s", rec.Code, rec.Body.String())
	}

	// S3Calls returns a copy of every answered request in arrival order.
	calls := s.S3Calls()
	if len(calls) < 8 {
		t.Fatalf("%d S3 calls, want at least 8", len(calls))
	}
	if c := calls[0]; c.Op != "GetObject" || c.Bucket != "bucket-a" || c.Key != "a b.txt" || c.Region != "us-west-2" ||
		c.AccessKey != "AKIASTUBKEY00000001" || c.Status != http.StatusOK {
		t.Errorf("first call = %+v", c)
	}
	if c := calls[3]; c.Op != "GetObject" || c.Region != "us-east-1" || c.Status != http.StatusMovedPermanently {
		t.Errorf("redirected call = %+v", c)
	}
	if c := calls[5]; c.Op != "ListObjectsV2" || c.Key != "" || c.Status != http.StatusOK {
		t.Errorf("list call = %+v", c)
	}
	calls[0].Op = "changed"
	if s.S3Calls()[0].Op != "GetObject" {
		t.Error("S3Calls returned the server's own slice")
	}
	// isS3 recognises only S3 SigV4 credentials.
	if !isS3(s3Request("http://stub/bucket-a", s3Auth("K", "us-west-2"))) ||
		isS3(s3Request("http://stub/bucket-a", "AWS4-HMAC-SHA256 Credential=K/20260101/us-east-1/sts/aws4_request")) {
		t.Error("isS3 did not classify the authorization header")
	}
}
