//go:build connector_development

package streamclient

import (
	"context"
	"math"
	"nbsr.local/client/nbsr-go-client/internal/authority"
	"nbsr.local/client/nbsr-go-client/internal/corestate"
	"nbsr.local/client/nbsr-go-client/internal/session"
	"time"
)

// DevelopmentTimerClock supplies Unix seconds and schedules absolute deadlines
// on the Go timer used by the session manager. synctest virtualizes both.
type DevelopmentTimerClock struct{}

func (DevelopmentTimerClock) NowUnix() uint64 { return uint64(time.Now().Unix()) }

func (DevelopmentTimerClock) AfterUnixFunc(at uint64, f func()) func() {
	now := time.Now()
	var delay time.Duration
	if sec := uint64(now.Unix()); at > sec {
		seconds := min(at-sec, uint64(math.MaxInt64/int64(time.Second)))
		delay = time.Duration(seconds)*time.Second - time.Duration(now.Nanosecond())
	}
	timer := time.AfterFunc(delay, f)
	return func() { timer.Stop() }
}

// DevelopmentOwnedChannel composes supplied application authority with the
// existing registration gate. It creates no authenticated runtime permit.
type DevelopmentOwnedChannel struct {
	channel *OwnedChannel
	Work    *session.DevelopmentRegistrationWork
	config  OwnedChannelConfig
}

func NewDevelopmentOwnedChannel(ctx context.Context, c OwnedChannelConfig, clock session.Clock) (*DevelopmentOwnedChannel, error) {
	return newDevelopmentOwnedChannel(ctx, c, clock, defaultMaxStreams, defaultMaxPending)
}

// NewDevelopmentSaturationChannel selects the bounded Stage 4 fixture profile.
func NewDevelopmentSaturationChannel(ctx context.Context, c OwnedChannelConfig, clock session.Clock) (*DevelopmentOwnedChannel, error) {
	return newDevelopmentOwnedChannel(ctx, c, clock, 8, 4)
}

func newDevelopmentOwnedChannel(ctx context.Context, c OwnedChannelConfig, clock session.Clock, maxStreams, maxPending int) (*DevelopmentOwnedChannel, error) {
	if clock == nil || c.Now == 0 || clock.NowUnix() != c.Now {
		return nil, session.ErrInvalidSession
	}
	// MemoryRegistry validates test credentials against wall time. Give only
	// these synthetic credentials a window spanning wall and logical time;
	// registration and application permission deadlines remain unchanged.
	wall := uint64(time.Now().Unix())
	channel, err := newOwnedChannel(ctx, c, clock, min(c.Now, wall)-1, max(c.ExpiresAt, wall+60), maxStreams, maxPending)
	if err != nil {
		return nil, err
	}
	return &DevelopmentOwnedChannel{channel: channel, config: c}, nil
}
func (o *DevelopmentOwnedChannel) Bind(reg session.DevelopmentRegistrationFixture, mapping session.DevelopmentServiceNameFixture, p session.DevelopmentWorkPermissionFixture) error {
	snapshot, err := o.channel.manager.ServiceChannel(o.channel.generation, o.channel.handle)
	if err != nil {
		return err
	}
	work, err := o.channel.manager.BindDevelopmentNamedRegistration(snapshot, reg, mapping, p)
	if err == nil {
		o.Work = work
	}
	return err
}
func (o *DevelopmentOwnedChannel) Close() error {
	if err := o.channel.manager.CloseServiceChannel(o.channel.generation, o.channel.handle); err != nil {
		return err
	}
	return o.channel.Close()
}
func (o *DevelopmentOwnedChannel) Usage() session.Usage { return o.channel.manager.Usage() }

func (o *DevelopmentOwnedChannel) Open(ctx context.Context) (*session.ApplicationStream, error) {
	if o.Work == nil {
		return nil, session.ErrDevelopmentRegistration
	}
	return o.channel.Open(ctx)
}

// Retire/Reopen reuse the same Manager, preserving registration generation,
// time and denial floors across the next explicitly supplied transport fixture.
func (o *DevelopmentOwnedChannel) Retire() error {
	return o.channel.manager.CloseServiceChannel(o.channel.generation, o.channel.handle)
}
func (o *DevelopmentOwnedChannel) Reopen() error {
	if u := o.Usage(); u.Channels != 0 || u.ApplicationStreams != 0 || u.PendingAdmissions != 0 {
		return session.ErrDevelopmentCleanup
	}
	c := o.config
	snapshot, err := o.channel.manager.CreateServiceChannel(context.Background(), session.ServiceChannelRequest{Generation: o.channel.generation, ChannelID: corestate.ChannelID(c.ChannelID), ServiceIdentity: c.ServiceIdentity, ServiceDigest: corestate.ServiceDigest(c.ServiceDigest), RouteGrantDigest: corestate.RouteGrantDigest(c.RouteGrantDigest), AuthorityGeneration: corestate.AuthorityGeneration(c.AuthorityGeneration), ProofThumbprint: authority.ProofKeyThumbprint(c.ProofThumbprint)})
	if err != nil {
		return err
	}
	o.channel.handle = snapshot.Handle
	o.Work = nil
	return nil
}

func (o *DevelopmentOwnedChannel) Finish() error { return o.channel.Close() }
