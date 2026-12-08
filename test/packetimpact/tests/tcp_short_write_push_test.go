// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp_short_write_push_test

import (
	"flag"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/seqnum"
	"gvisor.dev/gvisor/test/packetimpact/testbench"
)

func init() {
	testbench.Initialize(flag.CommandLine)
}

// TestTCPShortWritePush tests that when a send fills the send buffer, the DUT
// sends all queued bytes at once. This includes bytes that Nagle's algorithm
// or TCP_CORK held before the send.
func TestTCPShortWritePush(t *testing.T) {
	dut := testbench.NewDUT(t)
	for _, tt := range []struct {
		name     string
		cork     bool
		blocking bool
	}{
		{name: "Nagle"},
		{name: "Cork", cork: true},
		{name: "NagleBlocking", blocking: true},
		{name: "CorkBlocking", cork: true, blocking: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			listenFD, remotePort := dut.CreateListener(t, unix.SOCK_STREAM, unix.IPPROTO_TCP, 1)
			defer dut.Close(t, listenFD)
			// The receive window and the initial congestion window must let
			// the DUT send all the queued bytes.
			conn := dut.Net.NewTCPIPv4(t, testbench.TCP{DstPort: &remotePort, WindowSize: testbench.Uint16(8192)}, testbench.TCP{SrcPort: &remotePort})
			defer conn.Close(t)

			const mss = 1460
			options := make([]byte, header.TCPOptionMSSLength)
			header.EncodeMSSOption(mss, options)
			conn.ConnectWithOptions(t, options)

			acceptFD, _ := dut.Accept(t, listenFD)
			defer dut.Close(t, acceptFD)
			// The DUT raises a send buffer size of 1 to its minimum, so that a
			// large send is short.
			dut.SetSockOptInt(t, acceptFD, unix.SOL_SOCKET, unix.SO_SNDBUF, 1)
			flags := int32(unix.MSG_DONTWAIT)
			if tt.blocking {
				// A blocking send returns a short count when this timeout
				// expires.
				dut.SetSockOptTimeval(t, acceptFD, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Usec: 10000})
				flags = 0
			}

			if tt.cork {
				dut.SetSockOptInt(t, acceptFD, unix.IPPROTO_TCP, unix.TCP_CORK, 1)
			} else {
				// Keep a small segment unacknowledged, so that Nagle's
				// algorithm holds a later partial segment.
				dut.Send(t, acceptFD, []byte{0}, 0)
				if _, err := conn.ExpectData(t, &testbench.TCP{}, &testbench.Payload{Bytes: []byte{0}}, time.Second); err != nil {
					t.Fatalf("expected the first byte: %s", err)
				}
			}
			start := *conn.RemoteSeqNum(t)

			// With TCP_CORK, the 200ms timer for the held bytes starts after
			// begin. With Nagle's algorithm, no timer sends them.
			begin := time.Now()
			held := make([]byte, 100)
			dut.Send(t, acceptFD, held, 0)
			if _, err := conn.ExpectData(t, &testbench.TCP{}, nil, 50*time.Millisecond); err == nil {
				t.Fatal("got a segment before the short write, want the DUT to hold the data")
			}
			if !tt.cork {
				// No timer sends the held bytes, so start the deadline after
				// the check.
				begin = time.Now()
			}

			payload := make([]byte, 1<<16)
			n := dut.Send(t, acceptFD, payload, flags)
			if n <= 0 || int(n) >= len(payload) {
				t.Fatalf("got send(_, %d bytes, %#x) = %d, want a short write", len(payload), flags, n)
			}
			want := start.Add(seqnum.Size(len(held) + int(n)))

			// Wait for less than the 200ms TCP_CORK timeout, and do not
			// acknowledge any data.
			got := start
			deadline := begin.Add(150 * time.Millisecond)
			for got.LessThan(want) {
				// Slow RPCs can use up the time before the deadline, so
				// always wait a short time for the next segment.
				timeout := max(time.Until(deadline), 10*time.Millisecond)
				if _, err := conn.ExpectData(t, &testbench.TCP{}, nil, timeout); err != nil {
					break
				}
				if end := *conn.RemoteSeqNum(t); got.LessThan(end) {
					got = end
				}
			}
			if got != want {
				t.Fatalf("got %d of the %d queued bytes, want all of them", start.Size(got), start.Size(want))
			}
			// After 200ms, the TCP_CORK timer for the held bytes can also
			// send them.
			if elapsed := time.Since(begin); tt.cork && elapsed >= 200*time.Millisecond {
				t.Fatalf("got the queued bytes %v after the first send, want them before the 200ms TCP_CORK timeout", elapsed)
			}
			if !tt.cork {
				return
			}

			// Acknowledge the data, so that the DUT does not retransmit it.
			conn.Send(t, testbench.TCP{Flags: testbench.TCPFlags(header.TCPFlagAck), AckNum: testbench.Uint32(uint32(want))})
			// Check that a later partial segment gets a TCP_CORK hold of its
			// own, after the timer for the earlier held bytes would expire.
			time.Sleep(time.Until(begin.Add(300 * time.Millisecond)))
			tail := []byte("tail")
			dut.Send(t, acceptFD, tail, 0)
			if _, err := conn.ExpectData(t, &testbench.TCP{}, nil, 100*time.Millisecond); err == nil {
				t.Fatal("got data before the TCP_CORK timeout, want TCP_CORK to hold it")
			}
			if _, err := conn.ExpectData(t, &testbench.TCP{}, &testbench.Payload{Bytes: tail}, time.Second); err != nil {
				t.Fatalf("expected the held bytes after the TCP_CORK timeout: %s", err)
			}
		})
	}
}
