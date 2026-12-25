//go:build connector_development && stage6_quic && stage11_quic && roadmap_join && roadmap_fixture && nbsr_live_enrollment_lab

package wirepeer

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"nbsr.local/interop/nbsr-go-peer/internal/streamcredit"
	"net/http"
	"time"
)

type stream64LabApplication struct {
	raw  ApplicationStream
	body io.ReadCloser
}

func stream64ReadID(body io.Reader, id string) error {
	var got [32]byte
	if _, e := io.ReadFull(body, got[:]); e != nil || string(got[:]) != id {
		return fmt.Errorf("correlated origin ID: %w", errLiveLab)
	}
	return nil
}
func stream64Denied(ctx context.Context, ch *ServiceChannel, slot, epoch uint64, channel [16]byte) error {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, e := ch.OpenApplication(c)
	if e != nil {
		return fmt.Errorf("open bounded rejection lane: %w", e)
	}
	defer raw.Close()
	deadline, _ := c.Deadline()
	bounded, ok := raw.(interface{ SetDeadline(time.Time) error })
	if !ok || bounded.SetDeadline(deadline) != nil {
		return errLiveLab
	}
	pre, e := streamcredit.EncodePreface(channel, 1, epoch, slot, uint64(raw.StreamID()))
	if e != nil {
		return e
	}
	if _, e = raw.Write(pre); e != nil {
		return e
	}
	var b [1]byte
	if _, e = io.ReadFull(raw, b[:]); e != nil || b[0] != 1 {
		return fmt.Errorf("missing explicit stream64 denial: %w", errors.Join(errLiveLab, e))
	}
	return nil
}
func stream64Open(ctx context.Context, ch *ServiceChannel, slot uint64, service, id string) (stream64LabApplication, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, credit, e := compactV3ProbeCredit(c, ch, slot)
	if e != nil || credit != 0 {
		return stream64LabApplication{}, fmt.Errorf("stream64 admission: %w", errLiveLab)
	}
	if _, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %s\r\n\r\n", service, id); e != nil {
		return stream64LabApplication{}, e
	}
	if e = raw.Close(); e != nil {
		return stream64LabApplication{}, e
	}
	res, e := http.ReadResponse(bufio.NewReader(raw), nil)
	if e != nil {
		return stream64LabApplication{}, e
	}
	var b [1]byte
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return stream64LabApplication{}, errLiveLab
	}
	if _, e = io.ReadFull(res.Body, b[:]); e != nil || b[0] != 'P' || stream64ReadID(res.Body, id) != nil {
		res.Body.Close()
		return stream64LabApplication{}, errLiveLab
	}
	return stream64LabApplication{raw, res.Body}, nil
}

func stream64OpenEpoch(ctx context.Context, ch *ServiceChannel, epoch, slot uint64, service, id string) (stream64LabApplication, error) {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, e := ch.OpenApplication(c)
	if e != nil {
		return stream64LabApplication{}, e
	}
	success := false
	defer func() {
		if !success {
			raw.Close()
		}
	}()
	bounded, ok := raw.(interface{ SetDeadline(time.Time) error })
	deadline, _ := c.Deadline()
	if !ok || bounded.SetDeadline(deadline) != nil {
		return stream64LabApplication{}, errLiveLab
	}
	pre, e := streamcredit.EncodePreface(ch.ChannelID(), 1, epoch, slot, uint64(raw.StreamID()))
	if e != nil {
		return stream64LabApplication{}, e
	}
	if _, e = raw.Write(pre); e != nil {
		return stream64LabApplication{}, e
	}
	var decision [1]byte
	if _, e = io.ReadFull(raw, decision[:]); e != nil || decision[0] != 0 {
		return stream64LabApplication{}, fmt.Errorf("epoch admission %d/%d: %w", epoch, slot, errors.Join(errLiveLab, e))
	}
	limit, ok := ctx.Deadline()
	if !ok || bounded.SetDeadline(limit) != nil {
		return stream64LabApplication{}, errLiveLab
	}
	if _, e = fmt.Fprintf(raw, "GET / HTTP/1.1\r\nHost: %s\r\nX-NBSR-Lab-Request-ID: %s\r\n\r\n", service, id); e != nil {
		return stream64LabApplication{}, e
	}
	if e = raw.Close(); e != nil {
		return stream64LabApplication{}, e
	}
	res, e := http.ReadResponse(bufio.NewReader(raw), nil)
	if e != nil {
		return stream64LabApplication{}, e
	}
	var b [1]byte
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return stream64LabApplication{}, errLiveLab
	}
	if _, e = io.ReadFull(res.Body, b[:]); e != nil || b[0] != 'P' || stream64ReadID(res.Body, id) != nil {
		res.Body.Close()
		return stream64LabApplication{}, errLiveLab
	}
	success = true
	return stream64LabApplication{raw, res.Body}, nil
}
