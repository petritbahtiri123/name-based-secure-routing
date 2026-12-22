//go:build roadmap_fixture

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"nbsr.local/client/nbsr-go-client/demo/internal/client"
	"nbsr.local/client/nbsr-go-client/demo/internal/fixture"
	"nbsr.local/client/nbsr-go-client/internal/authority"
)

// The parent owns both anonymous pipes; no TCP/UDP admin listener is exposed.
// The only network listener created by this mode belongs to the real TLS ACP
// authority on loopback; the parent must authenticate local operator commands.
const desktopProcessMode = "desktop-control-only"
const desktopAppProofMode = "desktop-application-proof"

type desktopReply struct {
	Status      string                            `json:"status"`
	State       string                            `json:"state,omitempty"`
	Message     string                            `json:"message,omitempty"`
	Service     string                            `json:"service,omitempty"`
	Receipt     *client.DesktopPairReceipt        `json:"receipt,omitempty"`
	Application *client.DesktopApplicationReceipt `json:"application,omitempty"`
	Profile     *client.DesktopControlProfile     `json:"profile,omitempty"`
}

type desktopCommand struct {
	action string
	words  []string
}

func parseDesktopCommand(raw []byte) (desktopCommand, error) {
	var command desktopCommand
	invalid := errors.New("invalid private desktop command")
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return command, invalid
	}
	seen := map[string]bool{}
	for d.More() {
		token, e := d.Token()
		name, ok := token.(string)
		if e != nil || !ok || seen[name] {
			return desktopCommand{}, invalid
		}
		seen[name] = true
		switch name {
		case "action":
			e = d.Decode(&command.action)
		case "words":
			e = d.Decode(&command.words)
		default:
			return desktopCommand{}, invalid
		}
		if e != nil {
			return desktopCommand{}, invalid
		}
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return desktopCommand{}, invalid
	}
	if _, e = d.Token(); e != io.EOF {
		return desktopCommand{}, invalid
	}
	switch command.action {
	case "pair", "check", "application", "profile", "quit":
		if len(seen) != 1 {
			return desktopCommand{}, invalid
		}
	case "operator":
		if len(seen) != 2 || len(command.words) < 1 || len(command.words) > 4 {
			return desktopCommand{}, invalid
		}
		for _, w := range command.words {
			if len(w) < 1 || len(w) > 80 {
				return desktopCommand{}, invalid
			}
		}
	default:
		return desktopCommand{}, invalid
	}
	return command, nil
}

func runDesktopControl(ctx context.Context, input io.Reader, output io.Writer) error {
	return runDesktopControlWithGateway(ctx, input, output, "")
}

func runDesktopControlWithGateway(ctx context.Context, input io.Reader, output io.Writer, gateway string) error {
	// Own the entire temporary lab; credentials are not written into the
	// repository, delivered to the UI, or reused across invocations.
	directory, err := fixture.NewOwnedDesktopTempDir("nbsr-desktop-control-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(directory)
	session, err := client.NewDesktopControlSession(directory)
	if err != nil {
		return err
	}
	defer session.Close()
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 1024), 4096)
	return runDesktopCommands(ctx, scanner, output, session, gateway, false)
}
func runDesktopCommands(ctx context.Context, scanner *bufio.Scanner, output io.Writer, session *client.DesktopControlSession, gateway string, protected bool) error {
	encoder := json.NewEncoder(output)
	mode := desktopProcessMode
	if gateway != "" {
		mode = desktopAppProofMode
	}
	if protected {
		mode = "desktop-protected-profile"
	}
	if err := encoder.Encode(desktopReply{Status: "ok", State: mode, Service: "nbsr-demo-service-a-v1"}); err != nil {
		return err
	}
	var err error
	for scanner.Scan() {
		if err = ctx.Err(); err != nil {
			return err
		}
		if len(scanner.Bytes()) > 4096 {
			if err = encoder.Encode(desktopReply{Status: "error"}); err != nil {
				return err
			}
			continue
		}
		command, err := parseDesktopCommand(scanner.Bytes())
		if err != nil {
			if err = encoder.Encode(desktopReply{Status: "error"}); err != nil {
				return err
			}
			continue
		}
		rep := desktopReply{Status: "ok"}
		timeout := 8 * time.Second
		if command.action == "application" {
			timeout = 22 * time.Second
		}
		if protected && runtime.GOOS == "linux" {
			timeout = 45 * time.Second
		}
		call, cancel := context.WithTimeout(ctx, timeout)
		switch command.action {
		case "pair":
			receipt, e := session.Pair(call)
			if e != nil {
				rep.Status = "error"
			} else {
				rep.Receipt = &receipt
			}
		case "check":
			state, e := session.Check(call)
			rep.State = state
			if e != nil {
				rep.Status = "error"
			}
		case "application":
			if gateway == "" {
				rep.Status = "denied"
			} else {
				receipt, e := session.ProveSignedApplication(call, gateway)
				if e != nil {
					rep.Status = "error"
				} else {
					rep.Application = &receipt
				}
			}
		case "profile":
			if !protected {
				rep.Status = "denied"
			} else {
				profile, e := session.ProtectedProfile()
				if e != nil {
					rep.Status = "denied"
				} else {
					rep.Profile = &profile
				}
			}
		case "operator":
			message, e := session.Operator(command.words)
			if e != nil {
				rep.Status = "denied"
			} else {
				rep.Message = message
			}
		case "quit":
			cancel()
			return encoder.Encode(rep)
		}
		cancel()
		if err = encoder.Encode(rep); err != nil {
			return err
		}
	}
	return scanner.Err()
}
func maybeDesktopControl(args []string) (bool, error) {
	if len(args) > 0 && args[0] == "--internal-desktop-profile" {
		if len(args) != 3 || os.Getenv("NBSR_DESKTOP_CONTROL_PRIVATE") != "1" || (runtime.GOOS != "windows" && runtime.GOOS != "linux") {
			return true, errors.New("protected private lab parent required")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return true, runDesktopProtectedProfile(ctx, os.Stdin, os.Stdout, args[1], args[2])
	}
	if len(args) == 0 || args[0] != "--internal-desktop-control" {
		return false, nil
	}
	if (len(args) != 1 && (len(args) != 3 || args[1] != "--gateway-binary" || args[2] == "")) || os.Getenv("NBSR_DESKTOP_CONTROL_PRIVATE") != "1" {
		return true, errors.New("private lab parent required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	gateway := ""
	if len(args) == 3 {
		gateway = args[2]
	}
	return true, runDesktopControlWithGateway(ctx, os.Stdin, os.Stdout, gateway)
}

// Explicit private lab profile mode. It never removes or repairs the supplied
// directory. The trusted public commissioning first line on open comes from
// the authorized private parent retained outside the profile directory.
func runDesktopProtectedProfile(ctx context.Context, input io.Reader, output io.Writer, mode, dir string) error {
	if (runtime.GOOS != "windows" && runtime.GOOS != "linux") || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return authority.ErrStoragePathRejected
	}
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 1024), 16<<10)
	var session *client.DesktopControlSession
	var err error
	switch mode {
	case "provision":
		if err = authority.CreateLocalOperatorDirectory(dir); err != nil {
			return err
		}
		session, err = client.NewProtectedDesktopControlSession(dir)
	case "open":
		real, e := filepath.EvalSymlinks(dir)
		if e != nil || real != dir {
			return authority.ErrStoragePathRejected
		}
		if !scanner.Scan() {
			return errors.New("trusted profile required")
		}
		d := json.NewDecoder(bytes.NewReader(scanner.Bytes()))
		d.DisallowUnknownFields()
		var profile client.DesktopControlProfile
		if d.Decode(&profile) != nil {
			return errors.New("invalid trusted profile")
		}
		if _, e = d.Token(); e != io.EOF {
			return errors.New("unexpected profile data")
		}
		startupTimeout := 8 * time.Second
		if runtime.GOOS == "linux" {
			startupTimeout = 90 * time.Second
		}
		startup, cancel := context.WithTimeout(ctx, startupTimeout)
		session, err = client.OpenDesktopControlSession(startup, dir, profile)
		cancel()
	default:
		return errors.New("explicit provision or open required")
	}
	if err != nil {
		return err
	}
	defer session.Close()
	return runDesktopCommands(ctx, scanner, output, session, "", true)
}
