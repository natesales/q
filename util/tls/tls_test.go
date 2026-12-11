package tls

import (
	"crypto/tls"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseCurvesX25519MLKEM768(t *testing.T) {
	assert.Equal(t, []tls.CurveID{tls.X25519MLKEM768}, ParseCurves([]string{"X25519MLKEM768"}))
}
