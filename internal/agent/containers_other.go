//go:build !linux

package agent

// containersPlatform: Docker containers are watched on Linux only; other
// systems report containers unsupported.
const containersPlatform = false
