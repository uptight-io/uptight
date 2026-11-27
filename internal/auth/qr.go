package auth

import (
	"encoding/base64"

	"rsc.io/qr"
)

// qrScale is the size of one QR module in image pixels. A typical otpauth URI
// gives an image of about 300 pixels across.
const qrScale = 6

// QRPNG renders text (an otpauth:// URI) as a QR code PNG with medium error
// correction and a four-module quiet zone.
func QRPNG(text string) ([]byte, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	c.Scale = qrScale
	return c.PNG(), nil
}

// QRDataURL renders text as a QR code in a data: URL, which the enrolment page
// puts in an <img src>. The CSP already allows img-src data:, and the secret
// never leaves central as a separate image request.
func QRDataURL(text string) (string, error) {
	png, err := QRPNG(text)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}
