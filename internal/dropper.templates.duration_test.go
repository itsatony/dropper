package dropper

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{24 * time.Hour: "24h", 90 * time.Minute: "1h30m", 5 * time.Minute: "5m",
		10 * time.Minute: "10m", 20 * time.Hour: "20h", 10 * time.Second: "less than 1m"} {
		assert.Equal(t, want, shortDuration(d))
	}
}
