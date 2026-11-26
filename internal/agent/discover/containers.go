package discover

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"uptight.io/uptight/internal/agentproto"
)

// What the agent keeps of a container is decoded narrowly: the fields
// below and nothing else. Env, Cmd, Entrypoint, Mounts, networks and every
// label outside the allowlist are never decoded into anything the agent
// keeps, so a secret in them cannot reach an inventory item, a result or a
// log line.

// The labels the agent keeps (ContainerLabels.Values).
const (
	LabelComposeProject = "com.docker.compose.project"
	LabelComposeService = "com.docker.compose.service"
	LabelComposeNumber  = "com.docker.compose.container-number"
	LabelImageVersion   = "org.opencontainers.image.version"
	LabelImageRevision  = "org.opencontainers.image.revision"
	LabelUptightName    = "uptight.name"
	LabelUptightWatch   = "uptight.watch"
)

var keptLabels = []string{LabelComposeProject, LabelComposeService, LabelComposeNumber,
	LabelImageVersion, LabelImageRevision, LabelUptightName, LabelUptightWatch}

// ContainerLabels are a container's labels as the agent keeps them: the
// allowlisted values, plus flags for the labels that make a container
// builtin. Every other label is dropped while decoding.
type ContainerLabels struct {
	Values map[string]string

	Kubernetes    bool // an io.kubernetes.* label
	SwarmTask     bool // com.docker.swarm.task.id
	ComposeOneOff bool // com.docker.compose.oneoff=True (compose run)
	CI            bool // a GitLab runner or Testcontainers label
	Devcontainer  bool // a dev container label
}

// UnmarshalJSON keeps the allowlisted labels and the builtin flags.
func (l *ContainerLabels) UnmarshalJSON(b []byte) error {
	var all map[string]string
	if err := json.Unmarshal(b, &all); err != nil {
		return err
	}
	*l = ContainerLabels{}
	for k, v := range all {
		switch {
		case strings.HasPrefix(k, "io.kubernetes."):
			l.Kubernetes = true
		case k == "com.docker.swarm.task.id":
			l.SwarmTask = true
		case k == "com.docker.compose.oneoff":
			l.ComposeOneOff = strings.EqualFold(v, "true")
		case strings.HasPrefix(k, "com.gitlab.gitlab-runner."),
			k == "org.testcontainers", strings.HasPrefix(k, "org.testcontainers."):
			l.CI = true
		case strings.HasPrefix(k, "devcontainer."), strings.HasPrefix(k, "vsch."):
			l.Devcontainer = true
		}
		if slices.Contains(keptLabels, k) {
			if l.Values == nil {
				l.Values = map[string]string{}
			}
			l.Values[k] = validUTF8Cut(v, agentproto.MaxContainerField)
		}
	}
	return nil
}

// Get returns a kept label, "" when unset.
func (l ContainerLabels) Get(k string) string { return l.Values[k] }

// ContainerSummary is the narrow decode of one entry of GET
// /containers/json.
type ContainerSummary struct {
	ID      string          `json:"Id"`
	Names   []string        `json:"Names"`
	Image   string          `json:"Image"`
	Created int64           `json:"Created"`
	State   string          `json:"State"`
	Status  string          `json:"Status"`
	Labels  ContainerLabels `json:"Labels"`
	// Health is set by engines whose API is 1.52 or later; older ones say
	// it only in Status ("Up 2 hours (healthy)").
	Health *struct {
		Status string `json:"Status"`
	} `json:"Health"`
}

// Name is the container's name without Docker's leading "/".
func (s ContainerSummary) Name() string {
	if len(s.Names) == 0 {
		return ""
	}
	// A linked container lists more names ("/web/db"); the primary one
	// has no further "/".
	for _, n := range s.Names {
		n = strings.TrimPrefix(n, "/")
		if !strings.Contains(n, "/") {
			return n
		}
	}
	return strings.TrimPrefix(s.Names[0], "/")
}

// HealthStatus is the container's health from the listing: "healthy",
// "unhealthy", "starting" or "" (no health check).
func (s ContainerSummary) HealthStatus() string {
	if s.Health != nil {
		switch s.Health.Status {
		case "healthy", "unhealthy", "starting":
			return s.Health.Status
		}
		return ""
	}
	switch {
	case strings.HasSuffix(s.Status, "(healthy)"):
		return "healthy"
	case strings.HasSuffix(s.Status, "(unhealthy)"):
		return "unhealthy"
	case strings.HasSuffix(s.Status, "(health: starting)"):
		return "starting"
	}
	return ""
}

// upFor parses the uptime of a running container's Status ("Up 5
// seconds", "Up Less than a second (healthy)"), but only below a minute:
// enough to tell that a container started since it was last inspected.
var upSecondsRe = regexp.MustCompile(`^Up (Less than a second|([0-9]+) seconds?)`)

// StartedWithin reports whether a running container's Status says it
// started less than d ago (d at most a minute).
func (s ContainerSummary) StartedWithin(d time.Duration) bool {
	m := upSecondsRe.FindStringSubmatch(s.Status)
	if m == nil {
		return false
	}
	if m[2] == "" {
		return true
	}
	n := 0
	for _, c := range m[2] {
		n = n*10 + int(c-'0')
		if n > 3600 {
			return false
		}
	}
	return time.Duration(n)*time.Second < d
}

// ContainerInspect is the narrow decode of GET /containers/<id>/json.
type ContainerInspect struct {
	ID           string         `json:"Id"`
	Created      time.Time      `json:"Created"`
	Name         string         `json:"Name"`
	RestartCount int            `json:"RestartCount"`
	Image        string         `json:"Image"` // the image ID
	LogPath      string         `json:"LogPath"`
	State        ContainerState `json:"State"`
	Config       struct {
		Image  string          `json:"Image"`
		Labels ContainerLabels `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		RestartPolicy struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		AutoRemove bool `json:"AutoRemove"`
	} `json:"HostConfig"`
}

// ContainerState is the State of an inspected container.
type ContainerState struct {
	Status     string    `json:"Status"` // created|running|paused|restarting|removing|exited|dead
	Running    bool      `json:"Running"`
	Paused     bool      `json:"Paused"`
	Restarting bool      `json:"Restarting"`
	OOMKilled  bool      `json:"OOMKilled"`
	Dead       bool      `json:"Dead"`
	Pid        int       `json:"Pid"`
	ExitCode   int       `json:"ExitCode"`
	StartedAt  time.Time `json:"StartedAt"`
	FinishedAt time.Time `json:"FinishedAt"`
	Health     *struct {
		Status        string `json:"Status"`
		FailingStreak int    `json:"FailingStreak"`
		Log           []struct {
			ExitCode int    `json:"ExitCode"`
			Output   string `json:"Output"`
		} `json:"Log"`
	} `json:"Health"`
}

// HealthStatus is "healthy", "unhealthy", "starting" or "".
func (s ContainerState) HealthStatus() string {
	if s.Health == nil {
		return ""
	}
	switch s.Health.Status {
	case "healthy", "unhealthy", "starting":
		return s.Health.Status
	}
	return ""
}

// HealthOutput is the last health check's output, at most
// maxHealthOutput bytes, with control characters replaced and credential
// shapes redacted (RedactHealthOutput). The agent's container checker
// then scrubs every local secret value from it (scrubContainerInfo).
func (s ContainerState) HealthOutput() string {
	if s.Health == nil || len(s.Health.Log) == 0 {
		return ""
	}
	return RedactHealthOutput(s.Health.Log[len(s.Health.Log)-1].Output)
}

// maxHealthOutput bounds ContainerInfo.HealthOutput.
const maxHealthOutput = 200

// Credential shapes a health check commonly prints: URL userinfo, and
// key=value or "key": value pairs whose key names a secret.
var (
	userinfoRe   = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@`)
	secretKeys   = `(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth|authorization|credential)s?["']?\s*[:=]\s*`
	secretDQRe   = regexp.MustCompile(`(?i)(` + secretKeys + `)"[^"]*"`)
	secretSQRe   = regexp.MustCompile(`(?i)(` + secretKeys + `)'[^']*'`)
	secretKVRe   = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth|authorization|credential)s?["']?\s*[:=]\s*["']?)(?:bearer\s+|basic\s+)?[^\s"'&,;]+`)
	bearerRe     = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}`)
	whitespaceRe = regexp.MustCompile(`\s+`)
)

// RedactHealthOutput cleans a health check's output for the result
// detail: credential shapes redacted, whitespace and control characters
// collapsed to one space, invalid UTF-8 dropped, at most 200 bytes.
func RedactHealthOutput(s string) string {
	if len(s) > 4096 {
		s = s[:4096] // the engine keeps up to 4 KiB; never work on more
	}
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return ' '
		}
		return r
	}, s)
	s = userinfoRe.ReplaceAllString(s, "${1}[redacted]@")
	// A quoted value is redacted whole, spaces included.
	s = secretDQRe.ReplaceAllString(s, `${1}"[redacted]"`)
	s = secretSQRe.ReplaceAllString(s, `${1}'[redacted]'`)
	s = secretKVRe.ReplaceAllString(s, "${1}[redacted]")
	s = bearerRe.ReplaceAllString(s, "$1 [redacted]")
	s = strings.TrimSpace(whitespaceRe.ReplaceAllString(s, " "))
	return cutBytes(s, maxHealthOutput)
}

// ContainerName is the container's name without Docker's leading "/".
func (in ContainerInspect) ContainerName() string { return strings.TrimPrefix(in.Name, "/") }

// RestartPolicy is the container's restart policy, one of the
// agentproto.Restart* values ("" reads as RestartNo).
func (in ContainerInspect) RestartPolicy() string {
	switch p := in.HostConfig.RestartPolicy.Name; p {
	case agentproto.RestartAlways, agentproto.RestartUnlessStopped, agentproto.RestartOnFailure:
		return p
	}
	return agentproto.RestartNo
}

// ContainerIdentity is a container's item identity: its uptight.name label,
// else "<project>/<service>" from its compose labels, else its name. "|" is
// removed and the result cut to agentproto.MaxContainerField bytes. "" when
// nothing names it.
func ContainerIdentity(name string, l ContainerLabels) string {
	if id := UptightName(l); id != "" {
		return id
	}
	return ComposeIdentity(name, l)
}

// UptightName is the uptight.name label as an identity ("|" removed, cut),
// "" when unset.
func UptightName(l ContainerLabels) string { return cleanIdentity(l.Get(LabelUptightName)) }

// ComposeIdentity is the identity without the uptight.name label:
// "<project>/<service>" for a compose container, else its name.
func ComposeIdentity(name string, l ContainerLabels) string {
	p, s := l.Get(LabelComposeProject), l.Get(LabelComposeService)
	if p != "" && s != "" {
		return cleanIdentity(p + "/" + s)
	}
	return cleanIdentity(strings.TrimPrefix(name, "/"))
}

func cleanIdentity(s string) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "|", ""), "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return cutBytes(strings.TrimSpace(s), agentproto.MaxContainerField)
}

// CleanImageRef is an image reference as the agent reports it: any
// scheme and userinfo ("user:pass@registry/x") removed, cut to
// agentproto.MaxContainerField bytes. A digest ("nginx@sha256:...") is
// kept: its "@" follows the last "/".
func CleanImageRef(ref string) string {
	ref = strings.TrimSpace(ref)
	if i := strings.Index(ref, "://"); i >= 0 {
		ref = ref[i+3:]
	}
	if slash := strings.Index(ref, "/"); slash > 0 {
		if at := strings.LastIndex(ref[:slash], "@"); at >= 0 {
			ref = ref[at+1:]
		}
	}
	return cutBytes(strings.ToValidUTF8(ref, ""), agentproto.MaxContainerField)
}

// BuiltinReason is the agentproto.BuiltinContainer* key of a container the
// agent never inventories, from what its listing says, or "": Kubernetes
// pods, swarm tasks, compose one-offs, CI and build containers, dev
// containers, the agent's own container (selfID), and containers with a
// generated name and no compose or uptight label. A docker run --rm
// container is told only by its inspect (BuiltinInspectReason).
func BuiltinReason(s ContainerSummary, selfID string) string {
	l := s.Labels
	name := s.Name()
	switch {
	case selfID != "" && s.ID == selfID:
		return agentproto.BuiltinContainerSelf
	case l.Kubernetes:
		return agentproto.BuiltinContainerKubernetes
	case l.SwarmTask:
		return agentproto.BuiltinContainerSwarm
	case l.ComposeOneOff:
		return agentproto.BuiltinContainerOneOff
	case l.CI, strings.HasPrefix(name, "buildx_buildkit_"), strings.HasPrefix(s.Image, "moby/buildkit"):
		return agentproto.BuiltinContainerCI
	case l.Devcontainer:
		return agentproto.BuiltinContainerDevcontainer
	case GeneratedName(name) && l.Get(LabelComposeProject) == "" && l.Get(LabelUptightName) == "" && l.Get(LabelUptightWatch) == "":
		return agentproto.BuiltinContainerGenerated
	}
	return ""
}

// BuiltinInspectReason is the builtin key an inspect adds: docker run --rm
// (AutoRemove) unless an uptight label asks for the container.
func BuiltinInspectReason(in ContainerInspect) string {
	l := in.Config.Labels
	if in.HostConfig.AutoRemove && l.Get(LabelUptightName) == "" && l.Get(LabelUptightWatch) == "" {
		return agentproto.BuiltinContainerAutoRemove
	}
	return ""
}

// generatedRe is the shape of Docker's generated names: adjective_surname,
// with a digit appended on a collision.
var generatedRe = regexp.MustCompile(`^([a-z]+)_[a-z]+[0-9]?$`)

// GeneratedName reports whether name is one Docker generated
// (adjective_surname, such as "focused_turing"): the adjective must be one
// of Docker's.
func GeneratedName(name string) bool {
	m := generatedRe.FindStringSubmatch(name)
	return m != nil && slices.Contains(dockerAdjectives, m[1])
}

// dockerAdjectives are the left-hand words of Docker's name generator.
var dockerAdjectives = []string{
	"admiring", "adoring", "affectionate", "agitated", "amazing", "angry", "awesome", "beautiful",
	"blissful", "bold", "boring", "brave", "busy", "charming", "clever", "compassionate", "competent",
	"condescending", "confident", "cool", "cranky", "crazy", "dazzling", "determined", "distracted",
	"dreamy", "eager", "ecstatic", "elastic", "elated", "elegant", "eloquent", "epic", "exciting",
	"fervent", "festive", "flamboyant", "focused", "friendly", "frosty", "funny", "gallant", "gifted",
	"goofy", "gracious", "great", "happy", "hardcore", "heuristic", "hopeful", "hungry", "infallible",
	"inspiring", "intelligent", "interesting", "jolly", "jovial", "keen", "kind", "laughing", "loving",
	"lucid", "magical", "modest", "musing", "mystifying", "naughty", "nervous", "nice", "nifty",
	"nostalgic", "objective", "optimistic", "peaceful", "pedantic", "pensive", "practical", "priceless",
	"quirky", "quizzical", "recursing", "relaxed", "reverent", "romantic", "sad", "serene", "sharp",
	"silly", "sleepy", "stoic", "strange", "stupefied", "suspicious", "sweet", "tender", "thirsty",
	"trusting", "unruffled", "upbeat", "vibrant", "vigilant", "vigorous", "wizardly", "wonderful",
	"xenodochial", "youthful", "zealous", "zen",
}

// SelfContainerID returns the ID of the Docker container the agent runs
// in, or "" when it runs on the host: from procRoot/self/mountinfo, where
// Docker bind-mounts /etc/hostname from /var/lib/docker/containers/<id>/,
// else from a cgroup v1 path (.../docker/<id> or docker-<id>.scope) in
// procRoot/self/cgroup. Only the /etc/hostname mount counts: a host's own
// mount table can list other containers' shm mounts.
func SelfContainerID(procRoot string) string {
	if procRoot == "" {
		return ""
	}
	if id := scanContainerID(filepath.Join(procRoot, "self", "mountinfo"), func(line string) string {
		f := strings.Fields(line)
		if len(f) < 5 || f[4] != "/etc/hostname" {
			return ""
		}
		return matchID(hostnameRootRe, f[3])
	}); id != "" {
		return id
	}
	return scanContainerID(filepath.Join(procRoot, "self", "cgroup"), func(line string) string {
		return matchID(cgroupIDRe, line)
	})
}

var (
	hostnameRootRe = regexp.MustCompile(`/containers/([0-9a-f]{64})/hostname$`)
	cgroupIDRe     = regexp.MustCompile(`/docker[-/]([0-9a-f]{64})(?:\.scope)?$`)
)

func matchID(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func scanContainerID(path string, match func(line string) string) string {
	fh, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer fh.Close()
	sc := bufio.NewScanner(io.LimitReader(fh, 1<<20))
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for sc.Scan() {
		if id := match(sc.Text()); id != "" {
			return id
		}
	}
	return ""
}

// validUTF8Cut is cutBytes for strings that may hold invalid UTF-8.
func validUTF8Cut(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	return cutBytes(s, n)
}
