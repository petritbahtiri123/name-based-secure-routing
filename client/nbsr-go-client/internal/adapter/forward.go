package adapter

import (
	"context"
	"errors"
	"io"
)

const forwardBufferBytes = 32 * 1024

type relayCloseWriter interface{ CloseWrite() error }

// ForwardBounded relays one application flow without buffering the complete
// request or response and closes both endpoints before returning.
func ForwardBounded(ctx context.Context, application, secure io.ReadWriteCloser) error {
	return forwardBounded(ctx, application, secure, true)
}

// RelayBounded leaves final closure to the caller on normal completion.
// Cancellation or a copy error still closes both ends to unblock the pumps.
func RelayBounded(ctx context.Context, application, secure io.ReadWriteCloser) error {
	return forwardBounded(ctx, application, secure, false)
}

func forwardBounded(ctx context.Context, application, secure io.ReadWriteCloser, closeOnSuccess bool) error {

	type result struct{ err error }
	results := make(chan result, 2)
	copyDirection := func(destination io.Writer, source io.Reader) {
		buffer := make([]byte, forwardBufferBytes)
		_, err := io.CopyBuffer(destination, source, buffer)
		if writer, ok := destination.(relayCloseWriter); ok {
			err = errors.Join(err, writer.CloseWrite())
		}
		results <- result{err: err}
	}
	go copyDirection(secure, application)
	go copyDirection(application, secure)
	var combined error
	done := ctx.Done()
	closed := false
	closeEndpoints := func() {
		if !closed {
			closed = true
			combined = errors.Join(combined, application.Close(), secure.Close())
		}
	}
	for remaining := 2; remaining > 0; {
		select {
		case completed := <-results:
			remaining--
			combined = errors.Join(combined, completed.err)
			if completed.err != nil {
				closeEndpoints()
			}
		case <-done:
			combined = errors.Join(combined, ctx.Err())
			done = nil
			closeEndpoints()
		}
	}
	if closeOnSuccess {
		closeEndpoints()
	}
	return combined
}
