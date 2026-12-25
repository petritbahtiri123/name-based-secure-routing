//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package authority

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

type heldSupervisorFrontendPins struct {
	Root              string
	Frontend, Pairing [32]byte
}

func verifyHeldSupervisorFrontendFile(dir *os.File, name string, pin [32]byte) error {
	if pin == ([32]byte{}) {
		return ErrBindingMismatch
	}
	fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return ErrStoragePathRejected
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 1 || st.Size > 1<<20 {
		return ErrStoragePathRejected
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (1<<20)+1))
	if e != nil || n != st.Size || [32]byte(h.Sum(nil)) != pin {
		return ErrBindingMismatch
	}
	return nil
}

// The interpreter loads only the exact two pinned source byte strings. No
// package path is placed on sys.path, so unverified neighbour modules do not
// become executable. No grant/control/admin descriptors are passed to Python.
const heldSupervisorFrontendBootstrap = `
import hashlib, json, os, stat, sys, types
root, frontend_pin, pairing_pin, mode = sys.argv[1:]
rootfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
def load(name, pin):
    path = name + ".py"
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=rootfd)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o600 or s.st_uid != os.geteuid() or s.st_nlink != 1 or not 0 < s.st_size <= 1048576:
            raise RuntimeError("unpinned frontend source")
        raw = f.read(1048577)
    if len(raw) != s.st_size or hashlib.sha256(raw).hexdigest() != pin:
        raise RuntimeError("frontend source changed")
    m = types.ModuleType(name)
    m.__file__ = os.path.join(root, path)
    sys.modules[name] = m
    exec(compile(raw, m.__file__, "exec"), m.__dict__)
    return m
try:
    load("pairing_https", pairing_pin)
    frontend = load("held_desktop_control", frontend_pin)
finally:
    os.close(rootfd)
with frontend.HeldApplicationPublicBackend(os.fdopen(3, "rb", buffering=0), os.fdopen(4, "wb", buffering=0)) as ui:
    if mode == "view":
        frontend.run_held_application_view(ui)
    elif mode == "headless":
        for line in sys.stdin:
            op = line.strip()
            if op == "open": r = ui.open()
            elif op == "read": r = ui.read()
            elif op == "additional": r = ui.additional()
            elif op == "quit": r = ui.close()
            else: raise RuntimeError("nonpublic operation")
            print(json.dumps(r, separators=(",", ":")), flush=True)
            if op == "quit": break
    else: raise RuntimeError("unknown public frontend mode")
`

// Only a trusted same-host supervisor constructs this command. The caller
// owns the two public pipes; it never supplies a script, worker, route or key.
func newHeldSupervisorFrontendCommand(ctx context.Context, pins heldSupervisorFrontendPins, mode, display string, publicRead, publicWrite *os.File) (*exec.Cmd, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(pins.Root) || filepath.Clean(pins.Root) != pins.Root ||
		publicRead == nil || publicWrite == nil || !distinctHeldClientPipes(publicRead, publicWrite) {
		return nil, ErrInvalidAuthority
	}
	if mode != "headless" && mode != "view" || mode == "headless" && display != "" {
		return nil, ErrInvalidAuthority
	}
	if mode == "view" && !regexp.MustCompile(`^:[0-9]{1,2}(\.[0-9])?$`).MatchString(display) {
		return nil, ErrInvalidAuthority
	}
	dir, e := openLinuxEnrollmentDir(pins.Root)
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	if e = verifyHeldSupervisorFrontendFile(dir, "held_desktop_control.py", pins.Frontend); e != nil {
		return nil, e
	}
	if e = verifyHeldSupervisorFrontendFile(dir, "pairing_https.py", pins.Pairing); e != nil {
		return nil, e
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", heldSupervisorFrontendBootstrap, pins.Root, fmt.Sprintf("%x", pins.Frontend), fmt.Sprintf("%x", pins.Pairing), mode)
	cmd.Dir = pins.Root
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{publicRead, publicWrite}
	if mode == "view" {
		home, e := os.UserHomeDir()
		if e != nil || !filepath.IsAbs(home) {
			return nil, ErrStoragePathRejected
		}
		cmd.Env = []string{"DISPLAY=" + display, "HOME=" + home}
		if auth := os.Getenv("XAUTHORITY"); auth != "" && filepath.IsAbs(auth) {
			cmd.Env = append(cmd.Env, "XAUTHORITY="+auth)
		}
	}
	return cmd, nil
}

type heldSupervisorFrontendProcess struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error // published by closing done
}

func (p *heldSupervisorFrontendProcess) close() {
	p.cancel()
	<-p.done
}

// startHeldSupervisorFrontend owns the public lane and its frontend child.
// Host pipes, if any, are only used by the headless test/driver, never by the view.
func startHeldSupervisorFrontend(ctx context.Context, pins heldSupervisorFrontendPins, mode, display string, hostIn, hostOut *os.File, handle func(context.Context, string) (heldClientReply, uint64, error)) (*heldSupervisorFrontendProcess, error) {
	if ctx == nil || ctx.Err() != nil || handle == nil {
		return nil, ErrInvalidAuthority
	}
	switch mode {
	case "headless":
		if hostIn == nil || hostOut == nil || !distinctHeldClientPipes(hostIn, hostOut) {
			return nil, ErrInvalidAuthority
		}
	case "view":
		if hostIn != nil || hostOut != nil {
			return nil, ErrInvalidAuthority
		}
	default:
		return nil, ErrInvalidAuthority
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	readRequest, guiWrite, e := os.Pipe()
	if e != nil {
		cancel()
		return nil, e
	}
	guiRead, writeResponse, e := os.Pipe()
	if e != nil {
		cancel()
		commissionedCloseFiles(readRequest, guiWrite)
		return nil, e
	}
	cmd, e := newHeldSupervisorFrontendCommand(ctx, pins, mode, display, guiRead, guiWrite)
	if e == nil {
		if mode == "headless" {
			cmd.Stdin = hostIn
			cmd.Stdout = hostOut
		}
		e = cmd.Start()
	}
	commissionedCloseFiles(guiRead, guiWrite)
	if e != nil {
		cancel()
		commissionedCloseFiles(readRequest, writeResponse)
		return nil, e
	}
	p := &heldSupervisorFrontendProcess{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(p.done)
		defer cancel()
		e := serveHeldSupervisorPublic(ctx, readRequest, writeResponse, handle)
		if e != nil {
			cancel()
		}
		waitErr := cmd.Wait()
		if e != nil {
			p.err = e
		} else {
			p.err = waitErr
		}
	}()
	return p, nil
}
