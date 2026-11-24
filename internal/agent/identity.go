package agent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// defaultMachineID is Deps.MachineIDPath's default. When it does not exist
// (macOS, Windows, the BSDs) the OS's own machine id stands in.
const defaultMachineID = "/etc/machine-id"

// AgentID derives the stable agent id from the machine id, or from a random id
// persisted in <stateDir>/agent-id when the machine id file is missing.
func AgentID(machineIDPath, stateDir string) (string, error) {
	id, err := PeekAgentID(machineIDPath, stateDir)
	if err != nil || id != "" {
		return id, err
	}
	p := filepath.Join(stateDir, "agent-id")
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id = hex.EncodeToString(raw)
	if err := writeFileAtomic(p, []byte(id+"\n")); err != nil {
		return "", err
	}
	return id, nil
}

// PeekAgentID returns the agent id AgentID would return, or "" when it would
// generate a new one. It writes nothing.
func PeekAgentID(machineIDPath, stateDir string) (string, error) {
	b, err := os.ReadFile(machineIDPath)
	if err == nil {
		switch id := strings.TrimSpace(string(b)); id {
		case "", "uninitialized":
			// systemd's first-boot placeholder, or an image build that
			// truncated the file: not an identity of this machine.
			slog.Warn("machine-id is blank or uninitialized; using the saved random agent id",
				"path", machineIDPath)
		default:
			sum := sha256.Sum256([]byte("uptight-agent:" + id))
			return hex.EncodeToString(sum[:])[:32], nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	} else if id, ok := nativeMachineID(); ok && machineIDPath == defaultMachineID {
		// macOS, Windows and the BSDs have no machine-id file: the OS's
		// own machine id keeps the agent id stable across reinstalls.
		sum := sha256.Sum256([]byte("uptight-agent:" + id))
		return hex.EncodeToString(sum[:])[:32], nil
	}
	if b, err := os.ReadFile(filepath.Join(stateDir, "agent-id")); err == nil {
		if id := strings.TrimSpace(string(b)); id != "" {
			return id, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return "", nil
}

// LoadKey returns the agent key saved for agentID, or "" when there is none.
// agent.key holds "<agent_id>\n<key>\n"; a key saved for another agent id
// (a state directory copied to another machine) is ignored with a warning,
// so this agent enrolls as itself. The legacy one-line format (the key
// alone) is read as this agent's key.
func LoadKey(stateDir, agentID string) (string, error) {
	b, err := os.ReadFile(filepath.Join(stateDir, "agent.key"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	id, key, ok := strings.Cut(strings.TrimSpace(string(b)), "\n")
	if !ok {
		return id, nil // legacy: the key alone
	}
	if id = strings.TrimSpace(id); id != agentID {
		slog.Warn("ignoring agent.key from another agent id", "agent_id", agentID, "key_agent_id", id)
		return "", nil
	}
	return strings.TrimSpace(key), nil
}

// SaveKey stores agentID's key atomically with mode 0600.
func SaveKey(stateDir, agentID, key string) error {
	return writeFileAtomic(filepath.Join(stateDir, "agent.key"), []byte(agentID+"\n"+key+"\n"))
}

// DeleteKey removes the saved key; a missing key is not an error.
func DeleteKey(stateDir string) error {
	err := os.Remove(filepath.Join(stateDir, "agent.key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
