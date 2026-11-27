package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"

	"github.com/maisem/tailmix/networkplan"
	"github.com/maisem/tailmix/operator"
	tailmixprofile "github.com/maisem/tailmix/profile"
	"github.com/maisem/tailmix/profilesocket"
	"github.com/maisem/tailmix/state"
	tailmixupdate "github.com/maisem/tailmix/update"
	tailmixversion "github.com/maisem/tailmix/version"
	"github.com/tailscale/wireguard-go/tun"
)

type profileSpec struct {
	ID             string
	Alias          string
	Dir            string
	MagicDNSSuffix string
	AuthKeyEnv     string
}

type operatorFlag []string

func (f *operatorFlag) String() string { return strings.Join(*f, ",") }

func (f *operatorFlag) Set(raw string) error {
	*f = append(*f, raw)
	return nil
}

type profileFlag []profileSpec

func (f *profileFlag) String() string {
	return fmt.Sprint([]profileSpec(*f))
}

func (f *profileFlag) Set(raw string) error {
	spec, err := parseProfileSpec(raw)
	if err != nil {
		return err
	}
	*f = append(*f, spec)
	return nil
}

type runtimeProfile struct {
	State      state.Profile
	AuthKeyEnv string
	Engine     tailmixprofile.Engine
	Tun        tun.Device
}

func main() {
	if handled, err := runChildProcess(os.Args[1:]); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	var profiles profileFlag
	var operators operatorFlag
	fs := flag.NewFlagSet("tailmixd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	statePath := fs.String("state", defaultStatePath(), "path to tailmix daemon state")
	mode := fs.String("mode", "tun", "networking mode: tun or socks")
	tunName := fs.String("tun-name", defaultTUNName(), "host TUN interface name")
	socketDir := fs.String("socket-dir", profilesocket.DefaultDir(), "directory for per-profile LocalAPI sockets")
	socksAddr := fs.String("socks", "127.0.0.1:1080", "aggregate SOCKS5 listen address")
	syntheticPool := fs.String("synthetic-pool", "", "IPv4 CIDR for effective peer/service and host NAT addresses (persisted; default "+networkplan.DefaultSyntheticPool+")")
	syntheticPoolV6 := fs.String("synthetic-pool-v6", "", "IPv6 CIDR for effective peer/service and host NAT addresses (persisted; default "+networkplan.DefaultSyntheticPoolV6+")")
	verbose := fs.Bool("verbose", false, "enable verbose per-profile tsnet logs")
	logUpload := fs.Bool("log-upload", false, "opt in to remote per-profile logtail uploads")
	logUploadURL := fs.String("log-upload-url", "", "replace the remote logtail upload base URL (requires -log-upload)")
	updateRoot := fs.String("update-root", installedUpdateRoot(os.Args[0]), "root of a direct installation eligible for automatic updates")
	autoUpdate := fs.Bool("auto-update", true, "automatically install stable tailmix updates")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Var(&operators, "operator", "user allowed to manage tailmix without root; repeatable: NAME, uid:N, gid:N or group:NAME")
	registerProfileFlags(fs, &profiles)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Fprintln(stdout, tailmixversion.GetMeta().Format("tailmixd"))
		return nil
	}
	if *statePath == "" {
		return fmt.Errorf("state path is required")
	}
	if *mode != "tun" && *mode != "socks" {
		return fmt.Errorf("invalid mode %q; want tun or socks", *mode)
	}
	if *mode == "tun" && *tunName == "" {
		return fmt.Errorf("TUN name is required in tun mode")
	}
	if *socketDir == "" {
		return fmt.Errorf("profile socket directory is required")
	}
	if *logUploadURL != "" && !*logUpload {
		return fmt.Errorf("log upload URL requires -log-upload")
	}
	if *mode == "socks" && *socksAddr == "" {
		return fmt.Errorf("socks listen address is required")
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(fs.Args(), " "))
	}
	operatorSet, err := operator.Parse(operators)
	if err != nil {
		return err
	}

	store := state.NewJSONStore(*statePath)
	st, err := store.Load()
	if err != nil {
		return err
	}
	switch st.Updates.State {
	case "checking", "applying", "restarting":
		st.Updates.State = "idle"
		st.Updates.AvailableVersion = ""
	}
	if err := networkplan.ConfigureSyntheticPools(&st, *syntheticPool, *syntheticPoolV6); err != nil {
		return err
	}
	runtimeProfiles, err := resolveProfiles(st, profiles, *statePath)
	if err != nil {
		return err
	}
	st.Profiles = stateProfiles(runtimeProfiles)
	if err := networkplan.EnsureHostIPs(&st); err != nil {
		return err
	}
	if err := store.Save(st); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "effective IP pools: IPv4 %s, IPv6 %s\n", st.SyntheticPool, st.SyntheticPoolV6)
	_ = stdout
	var updater binaryUpdater
	if *autoUpdate && *updateRoot != "" {
		updater = tailmixupdate.Client{Root: *updateRoot}
	}
	supervisor := newSupervisor(store, st, runtimeProfiles, daemonConfig{
		Mode:         *mode,
		TUNName:      *tunName,
		SocketDir:    *socketDir,
		Operators:    operatorSet,
		SOCKSAddr:    *socksAddr,
		Verbose:      *verbose,
		LogUpload:    *logUpload,
		LogUploadURL: *logUploadURL,
		Stderr:       stderr,
		Updater:      updater,
		Version:      tailmixversion.GetMeta().Short,
		UpdateRoot:   *updateRoot,
		UpdateDelay:  defaultUpdateDelay,
		Interfaces:   systemInterfaces,
	})
	err = supervisor.Run(ctx)
	var restart *updateRestart
	if errors.As(err, &restart) {
		return restart.exec(os.Args, os.Environ())
	}
	return err
}

func registerProfileFlags(fs *flag.FlagSet, profiles *profileFlag) {
	const usage = "profile config: id=work,dir=/path[,suffix=tailnet.ts.net][,auth-key-env=ENV]"
	fs.Var(profiles, "profile", usage)
	fs.Var(profiles, "p", usage+" (shorthand)")
}

func defaultStatePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return filepath.Join(".", "tailmix-state.json")
	}
	return filepath.Join(dir, "tailmix", "state.json")
}

func installedUpdateRoot(argv0 string) string {
	path, err := filepath.Abs(argv0)
	if err != nil {
		return ""
	}
	dir := filepath.Dir(path)
	if filepath.Base(dir) != "current" {
		return ""
	}
	return filepath.Dir(dir)
}

func defaultTUNName() string {
	if runtime.GOOS == "darwin" {
		return "utun"
	}
	return "tailmix0"
}

func parseProfileSpec(raw string) (profileSpec, error) {
	var spec profileSpec
	if strings.TrimSpace(raw) == "" {
		return spec, fmt.Errorf("empty profile config")
	}
	for _, part := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			return spec, fmt.Errorf("profile field %q must be key=value", part)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if value == "" {
			return spec, fmt.Errorf("profile field %q is empty", key)
		}
		switch key {
		case "id":
			spec.ID = value
		case "alias":
			spec.Alias = value
		case "dir", "state-dir", "statedir":
			spec.Dir = value
		case "suffix", "magicdns-suffix", "magic-dns-suffix":
			spec.MagicDNSSuffix = value
		case "auth-key-env", "authkey-env":
			spec.AuthKeyEnv = value
		case "hostname":
			return spec, errors.New("profile field hostname was removed; use tailmix ts -p <profile> set --hostname")
		default:
			return spec, fmt.Errorf("unknown profile field %q", key)
		}
	}
	if spec.ID == "" {
		spec.ID = spec.Alias
	}
	if spec.Alias == "" {
		spec.Alias = spec.ID
	}
	if spec.ID == "" {
		return spec, fmt.Errorf("profile id or alias is required")
	}
	return spec, nil
}

func resolveProfiles(st state.State, specs []profileSpec, statePath string) ([]runtimeProfile, error) {
	byID := map[string]runtimeProfile{}
	var order []string
	for _, p := range st.Profiles {
		if p.ID == "" {
			return nil, fmt.Errorf("stored profile has empty id")
		}
		if _, ok := byID[p.ID]; !ok {
			order = append(order, p.ID)
		}
		byID[p.ID] = runtimeProfile{State: p}
	}
	for _, spec := range specs {
		rp := byID[spec.ID]
		if rp.State.ID == "" {
			rp.State.ID = spec.ID
			order = append(order, spec.ID)
		}
		if spec.Alias != "" {
			rp.State.Alias = spec.Alias
		}
		if spec.Dir != "" {
			rp.State.StateDir = spec.Dir
		}
		if spec.MagicDNSSuffix != "" {
			rp.State.MagicDNSSuffix = spec.MagicDNSSuffix
		}
		rp.AuthKeyEnv = spec.AuthKeyEnv
		byID[spec.ID] = rp
	}

	var out []runtimeProfile
	baseDir := filepath.Join(filepath.Dir(statePath), "profiles")
	for _, id := range order {
		rp := byID[id]
		if rp.State.Alias == "" {
			rp.State.Alias = rp.State.ID
		}
		if rp.State.StateDir == "" {
			rp.State.StateDir = filepath.Join(baseDir, rp.State.ID)
		}
		out = append(out, rp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].State.ID < out[j].State.ID })
	return out, nil
}

func dnsLabel(s string) string {
	var b strings.Builder
	lastHyphen := false
	for _, r := range strings.ToLower(s) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastHyphen = false
			continue
		}
		if !lastHyphen && b.Len() > 0 {
			b.WriteByte('-')
			lastHyphen = true
		}
	}
	label := strings.Trim(b.String(), "-")
	if label == "" {
		label = "profile"
	}
	if len(label) > 58 {
		label = strings.TrimRight(label[:58], "-")
	}
	return label
}

func tsnetConfig(rp runtimeProfile, stderr io.Writer, verbose, logUpload bool, logUploadURL string) (tailmixprofile.TSNetConfig, error) {
	authKey := ""
	if rp.AuthKeyEnv != "" {
		authKey = os.Getenv(rp.AuthKeyEnv)
		if authKey == "" {
			return tailmixprofile.TSNetConfig{}, fmt.Errorf("profile %q auth-key-env %s is empty", rp.State.ID, rp.AuthKeyEnv)
		}
	}
	cfg := tailmixprofile.TSNetConfig{
		ProfileID:      rp.State.ID,
		Alias:          rp.State.Alias,
		Dir:            rp.State.StateDir,
		AuthKey:        authKey,
		MagicDNSSuffix: rp.State.MagicDNSSuffix,
		UserLogf:       prefixedLogf(stderr, rp.State.ID),
		LogUpload:      logUpload,
		LogUploadURL:   logUploadURL,
		Tun:            rp.Tun,
	}
	if verbose {
		cfg.Logf = prefixedLogf(stderr, rp.State.ID)
	}
	return cfg, nil
}

func prefixedLogf(w io.Writer, prefix string) func(string, ...any) {
	return func(format string, args ...any) {
		msg := strings.TrimRight(fmt.Sprintf(format, args...), "\n")
		fmt.Fprintf(w, "[%s] %s\n", prefix, msg)
	}
}

func stateProfiles(profiles []runtimeProfile) []state.Profile {
	out := make([]state.Profile, 0, len(profiles))
	for _, rp := range profiles {
		out = append(out, rp.State)
	}
	return out
}
