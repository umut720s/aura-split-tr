//go:build windows && amd64 && aura_ci_wfp

// A dedicated WFP application ID for the hosted-runner test. No DNS or
// remote addresses. An access denial is distinct from all transport errors.
// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func main() {
	if len(os.Args) != 4 || len(os.Args[3]) == 0 || len(os.Args[3]) > 64 ||
		(os.Args[1] != "udp" && os.Args[1] != "tcp") {
		os.Exit(2)
	}
	dst, err := netip.ParseAddrPort(os.Args[2])
	if err != nil || !dst.Addr().IsLoopback() || dst.Port() == 0 {
		os.Exit(2)
	}
	c, err := net.DialTimeout(os.Args[1], dst.String(), 2*time.Second)
	if err == nil {
		if err = c.SetWriteDeadline(time.Now().Add(2 * time.Second)); err == nil {
			var n int
			n, err = c.Write([]byte(os.Args[3]))
			if err == nil && n != len(os.Args[3]) {
				err = io.ErrShortWrite
			}
		}
		_ = c.Close()
	}
	if errors.Is(err, windows.WSAEACCES) {
		os.Exit(10)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
