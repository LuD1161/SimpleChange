package entitykey

import "strings"

// AccessKey returns aws:<access key id> for an IAM access key. An access key
// has its own ID and its own lifetime (CreateAccessKey to DeleteAccessKey)
// but no ARN, so its ID is its key (docs/adr/0003, hub ADR-0002 "Noun and
// verb"). Access key IDs are unique across AWS, so the key carries no
// account. The IAM API defines the ID as 16 to 128 word characters
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_AccessKey.html);
// anything else is refused. The ID is never case-folded.
func AccessKey(id string) (string, error) {
	id = strings.TrimSpace(id)
	if len(id) < 16 || len(id) > 128 {
		return "", invalid("access key id %q must be 16 to 128 characters", id)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return "", invalid("access key id %q has a character other than a letter, digit or _", id)
		}
	}
	return ok("aws:" + id)
}
