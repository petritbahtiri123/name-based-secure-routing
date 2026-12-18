package authority

import (
	"context"
	"crypto/ed25519"
	"io"
)

const localStartupPipeRequestBytes = 64
const localStartupDecisionBytes = len(localStartupDomain) + 3*32 + 3*8 + ed25519.SignatureSize
const localCheckpointBytes = len(localCheckpointDomain) + 2*32 + 8 + ed25519.SignatureSize

// One request/one response on an inherited private pipe. The process owner
// must impose a deadline and close the write end of each direction. This
// function does not create a listener or accept a public endpoint.
func (s localOperatorSigner) serveStartupPipe(ctx context.Context, store singleScopeFloorFile, in io.Reader, out io.Writer, now uint64) error {
	if ctx == nil || in == nil || out == nil {
		return ErrInvalidAuthority
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	req, err := readLocalPipeExact(in, localStartupPipeRequestBytes)
	if err != nil {
		return err
	}
	fresh, stable, err := s.issue(ctx, store, [32]byte(req[:32]), [32]byte(req[32:]), now)
	if err != nil {
		return err
	}
	result := append(fresh, stable...)
	if n, err := out.Write(result); err != nil {
		return err
	} else if n != len(result) {
		return io.ErrShortWrite
	}
	return nil
}

func readLocalStartupPipe(in io.Reader) (fresh, stable []byte, err error) {
	result, err := readLocalPipeExact(in, localStartupDecisionBytes+localCheckpointBytes)
	if err != nil {
		return nil, nil, err
	}
	return result[:localStartupDecisionBytes:localStartupDecisionBytes], result[localStartupDecisionBytes:], nil
}

func readLocalPipeExact(in io.Reader, size int) ([]byte, error) {
	if in == nil {
		return nil, ErrInvalidAuthority
	}
	buf, err := io.ReadAll(io.LimitReader(in, int64(size)+1))
	if err != nil || len(buf) != size {
		return nil, ErrInvalidAuthority
	}
	return buf, nil
}
