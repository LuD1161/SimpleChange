package store

import "strings"

// noSessionName marks, in a store's session_name column, a session that has
// an ARN but no recorded name. STS allows no slash in a session name.
const noSessionName = "/"

// SessionNameColumn is what the SQL stores keep in session_name: nothing
// when the session ARN ends with the name, as nearly every one does, so the
// name is not stored twice. SessionNameFrom reads it back.
func SessionNameColumn(name, arn string) string {
	switch {
	case arn == "":
		return name
	case name == "":
		return noSessionName
	case name == arn[strings.LastIndexByte(arn, '/')+1:]:
		return ""
	}
	return name
}

// SessionNameFrom is the session name for a stored column value and ARN.
func SessionNameFrom(column, arn string) string {
	switch {
	case column == noSessionName:
		return ""
	case column == "" && arn != "":
		return arn[strings.LastIndexByte(arn, '/')+1:]
	}
	return column
}
