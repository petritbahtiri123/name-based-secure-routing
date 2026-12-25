//go:build linux && roadmap_fixture && roadmap_join && connector_development && stage6_quic && stage11_quic && nbsr_live_enrollment_lab

package main

import (
	"os"
	"syscall"
	"testing"
	"time"
)

func TestHeldAppInheritedPipeDeadline(t *testing.T) {
	var fds [4]int
	for i := range fds {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		defer w.Close()
		f := r
		if i%2 == 1 {
			f = w
		}
		fd, e := syscall.Dup(int(f.Fd()))
		if e != nil {
			t.Fatal(e)
		}
		if e = syscall.SetNonblock(fd, false); e != nil {
			syscall.Close(fd)
			t.Fatal(e)
		}
		fds[i] = fd
	}
	pipes, e := openHeldAppPipes(fds)
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range pipes {
		defer f.Close()
		if e = f.SetDeadline(time.Now().Add(time.Second)); e != nil {
			t.Fatal("inherited private pipe not deadline-capable", e)
		}
	}
}
func TestHeldAppRawBlockingDescriptorIsNotDeadlineCapable(t *testing.T) {
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	defer w.Close()
	fd, e := syscall.Dup(int(r.Fd()))
	if e != nil {
		t.Fatal(e)
	}
	if e = syscall.SetNonblock(fd, false); e != nil {
		syscall.Close(fd)
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(fd), "blocking")
	defer f.Close()
	if e = f.SetReadDeadline(time.Now().Add(time.Second)); e == nil {
		t.Fatal("blocking inherited descriptor unexpectedly deadline-capable")
	}
}
