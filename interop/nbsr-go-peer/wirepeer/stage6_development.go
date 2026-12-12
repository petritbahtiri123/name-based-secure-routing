//go:build connector_development && stage6_quic

package wirepeer

import (
	"context"
	"errors"
	"io"

	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
)

// FixtureIdentity is only for the pair supervisor's cleanup checks.
func (t *TransportSession) FixtureIdentity() string { return t.client.Identity() }

// OpenFixtureStream admits the first stream of a fresh, single-use channel.
func (c *ServiceChannel) OpenFixtureStream(ctx context.Context) (ApplicationStream, error) {
	channel := c.ChannelID()
	stream, err := c.OpenApplication(ctx)
	if err != nil {
		return nil, err
	}
	if stream.StreamID() != 4 {
		return nil, errors.New("expected first application stream")
	}
	preface, err := streamcredit.EncodePreface(channel, 1, 1, 0, uint64(stream.StreamID()))
	if err != nil {
		return nil, err
	}
	if _, err = stream.Write(preface); err != nil {
		return nil, err
	}
	var decision [1]byte
	if _, err = io.ReadFull(stream, decision[:]); err != nil {
		return nil, err
	}
	if decision[0] != 0 {
		return nil, errors.New("stream credit rejected")
	}
	return stream, nil
}
