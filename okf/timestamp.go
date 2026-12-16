package okf

import (
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// time.Parse also accepts one-digit hours, decimal commas and offsets
// such as +24:00 or +00:60. Check the clock and offset before parsing.
var clockAndOffset = regexp.MustCompile(`T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

// Timestamp reads an RFC 3339 date-time with an offset, or a YYYY-MM-DD date
// as midnight UTC.
func Timestamp(n *yaml.Node) (time.Time, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || (n.Tag != "!!str" && n.Tag != "!!timestamp") {
		return time.Time{}, false
	}
	value := strings.ToUpper(n.Value) // RFC 3339 allows lowercase t and z.
	layout := time.RFC3339
	if len(value) == len(time.DateOnly) {
		layout = time.DateOnly
	} else if !clockAndOffset.MatchString(value) {
		return time.Time{}, false
	}
	t, err := time.Parse(layout, value)
	return t, err == nil
}
