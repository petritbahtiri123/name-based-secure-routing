package session

// Optional local conformance gate. Production channels have no registration
// fixture. Calls to admit/detachable are serialized by Manager.mu.
type registrationAdmission interface {
	admit(uint64) error
	closeChannel() error
}

func (channel *channelEntry) admitRegistration(now uint64) error {
	if channel.registration == nil {
		return nil
	}
	return channel.registration.admit(now)
}
