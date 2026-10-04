package gomat

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

// Parallel sends on one channel must never reuse a message counter: with
// encryption the counter is also the AES-CCM nonce.
func TestConcurrentSendsUseDistinctCounters(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Skipf("no UDP socket: %v", err)
	}
	defer listener.Close()
	port := listener.LocalAddr().(*net.UDPAddr).Port

	sc, err := StartSecureChannel(net.ParseIP("127.0.0.1"), port, 0)
	if err != nil {
		t.Fatal(err)
	}
	const sends = 50
	var wg sync.WaitGroup
	for i := 0; i < sends; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sc.Send([]byte{0})
		}()
	}
	wg.Wait()

	seen := map[uint32]bool{}
	buf := make([]byte, 2048)
	listener.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < sends; i++ {
		n, _, err := listener.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("received %d of %d messages: %v", len(seen), sends, err)
		}
		var header MessageHeader
		header.Decode(bytes.NewBuffer(buf[:n]))
		if seen[header.MessageCounter] {
			t.Fatalf("counter %d sent twice", header.MessageCounter)
		}
		seen[header.MessageCounter] = true
	}
}
