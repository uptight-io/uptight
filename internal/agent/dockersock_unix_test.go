//go:build !windows

package agent

import (
	"io/fs"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeSock struct {
	mode     fs.FileMode
	uid, gid uint32
}

func (f fakeSock) Name() string       { return "docker.sock" }
func (f fakeSock) Size() int64        { return 0 }
func (f fakeSock) Mode() fs.FileMode  { return f.mode }
func (f fakeSock) ModTime() time.Time { return time.Time{} }
func (f fakeSock) IsDir() bool        { return false }
func (f fakeSock) Sys() any           { return &syscall.Stat_t{Uid: f.uid, Gid: f.gid} }

func TestSocketQualifies(t *testing.T) {
	docker := func(name string) (uint32, bool) { return 999, name == "docker" }
	noDocker := func(string) (uint32, bool) { return 0, false }
	for _, tc := range []struct {
		fi    fakeSock
		group func(string) (uint32, bool)
		want  string // "" qualifies
	}{
		{fakeSock{fs.ModeSocket | 0o660, 0, 0}, docker, ""},
		{fakeSock{fs.ModeSocket | 0o660, 0, 999}, docker, ""},
		{fakeSock{fs.ModeSocket | 0o600, 0, 0}, noDocker, ""},
		{fakeSock{fs.ModeSocket | 0o660, 1000, 999}, docker, "owned by uid 1000, not root"},
		{fakeSock{fs.ModeSocket | 0o660, 0, 1000}, docker, "group 1000 is neither root nor docker"},
		{fakeSock{fs.ModeSocket | 0o660, 0, 999}, noDocker, "group 999 is neither root nor docker"},
		{fakeSock{fs.ModeSocket | 0o666, 0, 999}, docker, "world-writable"},
		{fakeSock{0o660, 0, 0}, docker, "not a socket"},
		{fakeSock{fs.ModeSymlink | 0o777, 0, 0}, docker, "not a socket"},
	} {
		err := socketQualifies(tc.fi, tc.group)
		if tc.want == "" {
			require.NoError(t, err, "%+v", tc.fi)
		} else {
			require.EqualError(t, err, tc.want, "%+v", tc.fi)
		}
	}
}
