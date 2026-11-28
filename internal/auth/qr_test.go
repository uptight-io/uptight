package auth

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"rsc.io/qr"
)

const otpURI = "otpauth://totp/Uptight:alice?algorithm=SHA1&digits=6&issuer=Uptight&period=30&secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func TestQRDataURL(t *testing.T) {
	u, err := QRDataURL(otpURI)
	require.NoError(t, err)
	b64, ok := strings.CutPrefix(u, "data:image/png;base64,")
	require.True(t, ok)
	raw, err := base64.StdEncoding.DecodeString(b64)
	require.NoError(t, err)

	img, err := png.Decode(bytes.NewReader(raw))
	require.NoError(t, err)

	code, err := qr.Encode(otpURI, qr.M)
	require.NoError(t, err)
	side := (code.Size + 8) * qrScale // four-module quiet zone on each side
	require.Equal(t, side, img.Bounds().Dx())
	require.Equal(t, side, img.Bounds().Dy())

	dark := func(x, y int) bool {
		r, _, _, _ := img.At(x, y).RGBA()
		return r < 0x8000
	}
	require.False(t, dark(0, 0), "quiet zone is white")
	q := 4 * qrScale // first module of the top-left finder pattern
	require.True(t, dark(q, q), "finder pattern corner is black")
	require.True(t, dark(q+6*qrScale, q), "finder pattern is 7 modules wide")
	require.False(t, dark(q+7*qrScale, q), "separator after the finder")

	// Every module matches the encoder's bitmap.
	for y := range code.Size {
		for x := range code.Size {
			require.Equal(t, code.Black(x, y), dark((x+4)*qrScale+qrScale/2, (y+4)*qrScale+qrScale/2), "module %d,%d", x, y)
		}
	}
}

func TestQRTooLong(t *testing.T) {
	_, err := QRDataURL(strings.Repeat("x", 5000))
	require.Error(t, err)
}
