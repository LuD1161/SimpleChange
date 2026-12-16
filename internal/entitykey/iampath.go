package entitykey

import "strings"

// iamKinds are the IAM resource types whose ARNs carry a path between the
// type and the name, arn:aws:iam::<account>:role/<path>/<name>, and whose
// later calls name them by name alone, so the timeline keys them by name.
// Policies have paths too, but every call names a policy by its full ARN.
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
var iamKinds = []string{"role/", "user/", "group/"}

// SplitIAMPath splits the ARN of an IAM role, user or group into the name-only
// ARN the timeline keys it by (role/<name>) and its path ("/service/", or
// "/" for none). ok is false for any other ARN, which is returned as is.
// IAM names cannot contain "/", so the last segment is the name.
func SplitIAMPath(arn string) (nameOnly, path string, ok bool) {
	head, res, found := cutResource(arn)
	if !found {
		return arn, "", false
	}
	for _, k := range iamKinds {
		rest, isKind := strings.CutPrefix(res, k)
		if !isKind || rest == "" {
			continue
		}
		i := strings.LastIndexByte(rest, '/')
		if i < 0 {
			return arn, "/", true
		}
		return head + k + rest[i+1:], "/" + rest[:i+1], true
	}
	return arn, "", false
}

// WithIAMPath gives a name-only IAM role, user or group ARN its path. Any other
// ARN, or an empty or "/" path, returns the ARN unchanged.
func WithIAMPath(nameOnly, path string) string {
	if path == "" || path == "/" || !strings.HasPrefix(path, "/") || !strings.HasSuffix(path, "/") {
		return nameOnly
	}
	head, res, found := cutResource(nameOnly)
	if !found {
		return nameOnly
	}
	for _, k := range iamKinds {
		if name, isKind := strings.CutPrefix(res, k); isKind && name != "" && !strings.Contains(name, "/") {
			return head + k + path[1:] + name
		}
	}
	return nameOnly
}

// cutResource splits an IAM ARN after its account field: head ends with
// ":", res is the resource part.
func cutResource(arn string) (head, res string, ok bool) {
	p := strings.SplitN(arn, ":", 6)
	if len(p) != 6 || p[0] != "arn" || p[2] != "iam" {
		return "", "", false
	}
	return strings.Join(p[:5], ":") + ":", p[5], true
}
