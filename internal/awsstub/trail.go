package awsstub

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Trail is one trail DescribeTrails reports.
type Trail struct {
	Name, ARN, Bucket, Prefix, HomeRegion string
	Organization, MultiRegion             bool
}

// S3Call is one S3 request the stub answered.
type S3Call struct {
	Op        string // "ListObjectsV2" or "GetObject"
	Bucket    string
	Key       string // the object key, or the list prefix
	Region    string // the SigV4 signing region
	AccessKey string
	Status    int
}

// bucket is a stub S3 bucket: its region and objects by key.
type bucket struct {
	region  string
	objects map[string][]byte
	denied  bool
}

// AddTrail registers a trail for DescribeTrails to report.
func (s *Server) AddTrail(t Trail) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trails = append(s.trails, t)
}

// PutObject stores body at key in bucket, creating the bucket in region on
// first use. Requests signed for another region get S3's redirect, naming the
// bucket's region in x-amz-bucket-region.
func (s *Server) PutObject(bucketName, region, key string, body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.bucket(bucketName, region)
	b.objects[key] = body
}

// DenyBucket makes every request to bucketName fail with AccessDenied, as a
// bucket policy or a missing grant would.
func (s *Server) DenyBucket(bucketName, region string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bucket(bucketName, region).denied = true
}

// S3Calls returns every S3 request so far, in arrival order.
func (s *Server) S3Calls() []S3Call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]S3Call(nil), s.s3calls...)
}

func (s *Server) bucket(name, region string) *bucket {
	if s.buckets == nil {
		s.buckets = map[string]*bucket{}
	}
	b := s.buckets[name]
	if b == nil {
		b = &bucket{region: region, objects: map[string][]byte{}}
		s.buckets[name] = b
	}
	return b
}

// describeTrails answers CloudTrail DescribeTrails (awsJson1_1).
func (s *Server) describeTrails(w http.ResponseWriter) {
	type trail struct {
		Name                string `json:"Name"`
		TrailARN            string `json:"TrailARN"`
		S3BucketName        string `json:"S3BucketName,omitempty"`
		S3KeyPrefix         string `json:"S3KeyPrefix,omitempty"`
		HomeRegion          string `json:"HomeRegion"`
		IsOrganizationTrail bool   `json:"IsOrganizationTrail"`
		IsMultiRegionTrail  bool   `json:"IsMultiRegionTrail"`
	}
	s.mu.Lock()
	out := struct {
		TrailList []trail `json:"trailList"`
	}{TrailList: []trail{}}
	for _, t := range s.trails {
		out.TrailList = append(out.TrailList, trail{t.Name, t.ARN, t.Bucket, t.Prefix, t.HomeRegion, t.Organization, t.MultiRegion})
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	_ = json.NewEncoder(w).Encode(out)
}

// isS3 reports whether r is signed for S3.
func isS3(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Authorization"), "/s3/aws4_request")
}

// s3 answers path-style ListObjectsV2 (GET /<bucket>?list-type=2) and
// GetObject (GET /<bucket>/<key>), the two calls the trail reader makes.
func (s *Server) s3(w http.ResponseWriter, r *http.Request) {
	key, region := SigV4(r.Header.Get("Authorization"))
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/")
	name, objKey, _ := strings.Cut(path, "/")
	objKey, _ = url.PathUnescape(objKey)
	q := r.URL.Query()
	call := S3Call{Op: "GetObject", Bucket: name, Key: objKey, Region: region, AccessKey: key}
	if objKey == "" {
		call.Op, call.Key = "ListObjectsV2", q.Get("prefix")
	}

	s.mu.Lock()
	b := s.buckets[name]
	var (
		status int
		body   []byte
		ok     bool
	)
	switch {
	case b == nil:
		status = http.StatusNotFound
	case b.region != region:
		status = http.StatusMovedPermanently
		w.Header().Set("X-Amz-Bucket-Region", b.region)
	case b.denied:
		status = http.StatusForbidden
	case call.Op == "GetObject":
		body, ok = b.objects[objKey]
		status = http.StatusOK
		if !ok {
			status = http.StatusNotFound
		}
	default:
		status = http.StatusOK
		body = list(name, b, q)
	}
	call.Status = status
	s.s3calls = append(s.s3calls, call)
	s.mu.Unlock()

	switch status {
	case http.StatusOK:
		if call.Op == "ListObjectsV2" {
			w.Header().Set("Content-Type", "application/xml")
		}
		_, _ = w.Write(body)
	case http.StatusMovedPermanently:
		s3Error(w, status, "PermanentRedirect", "The bucket you are attempting to access must be addressed using the specified endpoint.")
	case http.StatusForbidden:
		s3Error(w, status, "AccessDenied", "Access Denied")
	default:
		code := "NoSuchKey"
		if b == nil {
			code = "NoSuchBucket"
		}
		s3Error(w, status, code, "not found")
	}
}

func s3Error(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>STUBREQUEST0001</RequestId></Error>`, code, msg)
}

// list builds a ListObjectsV2 result over b's keys: those under prefix, with
// keys past a delimiter rolled up into common prefixes, paged by max-keys
// with the continuation token as the index of the next entry.
func list(name string, b *bucket, q url.Values) []byte {
	prefix, delim := q.Get("prefix"), q.Get("delimiter")
	keys := make([]string, 0, len(b.objects))
	for k := range b.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	type entry struct {
		key    string
		common bool
	}
	var entries []entry
	seen := map[string]bool{}
	for _, k := range keys {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := k[len(prefix):]
		if delim != "" {
			if i := strings.Index(rest, delim); i >= 0 {
				cp := prefix + rest[:i+len(delim)]
				if !seen[cp] {
					seen[cp] = true
					entries = append(entries, entry{cp, true})
				}
				continue
			}
		}
		entries = append(entries, entry{k, false})
	}
	max := 1000
	if m, err := strconv.Atoi(q.Get("max-keys")); err == nil && m >= 0 {
		max = m
	}
	start, _ := strconv.Atoi(q.Get("continuation-token"))
	end := min(start+max, len(entries))
	start = min(start, end)

	type content struct {
		Key  string `xml:"Key"`
		Size int    `xml:"Size"`
	}
	type commonPrefix struct {
		Prefix string `xml:"Prefix"`
	}
	res := struct {
		XMLName        xml.Name       `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		Name           string         `xml:"Name"`
		Prefix         string         `xml:"Prefix"`
		Delimiter      string         `xml:"Delimiter,omitempty"`
		KeyCount       int            `xml:"KeyCount"`
		MaxKeys        int            `xml:"MaxKeys"`
		IsTruncated    bool           `xml:"IsTruncated"`
		NextToken      string         `xml:"NextContinuationToken,omitempty"`
		Contents       []content      `xml:"Contents"`
		CommonPrefixes []commonPrefix `xml:"CommonPrefixes"`
	}{Name: name, Prefix: prefix, Delimiter: delim, MaxKeys: max, KeyCount: end - start}
	for _, e := range entries[start:end] {
		if e.common {
			res.CommonPrefixes = append(res.CommonPrefixes, commonPrefix{e.key})
		} else {
			res.Contents = append(res.Contents, content{e.key, len(b.objects[e.key])})
		}
	}
	if end < len(entries) {
		res.IsTruncated, res.NextToken = true, strconv.Itoa(end)
	}
	out, _ := xml.Marshal(res)
	return append([]byte(xml.Header), out...)
}
