package authority

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

type boundedStartupReply struct{ data bytes.Buffer }

func (w *boundedStartupReply) Write(p []byte) (int, error) {
	if len(p) > localStartupDecisionBytes+localCheckpointBytes-w.data.Len() {
		return 0, ErrInvalidAuthority
	}
	return w.data.Write(p)
}

// newCommand is supplied by the installed process owner, never by a
// service config field. It must create a fresh child with CommandContext.
// Only one fixed-size request and response travel on inherited stdio.
func exchangeOwnedLocalStartup(ctx context.Context, newCommand func(context.Context) *exec.Cmd,
	binding, challenge [32]byte,
) ([]byte, []byte, error) {
	if ctx == nil || newCommand == nil || binding == ([32]byte{}) || challenge == ([32]byte{}) {
		return nil, nil, ErrInvalidAuthority
	}
	supervised, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := newCommand(supervised)
	if cmd == nil || cmd.Cancel == nil || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, nil, ErrInvalidAuthority
	}
	request := append(append([]byte(nil), binding[:]...), challenge[:]...)
	var reply boundedStartupReply
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(request), &reply, io.Discard
	cmd.WaitDelay = 500 * time.Millisecond
	if err := cmd.Run(); err != nil || supervised.Err() != nil {
		return nil, nil, errors.Join(ErrNotReady, supervised.Err())
	}
	return readLocalStartupPipe(&reply.data)
}
