//go:build windows && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import "nbsr.local/client/nbsr-go-client/internal/authority"

// The optional application IPC is not commissioned on Windows; keep the
// existing Windows protected control-only client unchanged.
func runHeldApplication(root, profile string) error { return authority.ErrInvalidAuthority }
