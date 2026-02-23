package utils

import (
	"log"
	"net"
	"time"
)

// ConfigureTCP optimizes a TCP connection for low-latency proxy traffic.
// It disables Nagle's algorithm (NoDelay) and enables KeepAlive.
func ConfigureTCP(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok {
		// CRITICAL: Disable Nagle's alg. Send data immediately, even if small.
		if err := tcp.SetNoDelay(true); err != nil {
			log.Printf("⚠️ Failed to set NoDelay: %v", err)
		}
		// Detect dead peers faster
		tcp.SetKeepAlive(true)
		tcp.SetKeepAlivePeriod(30 * time.Second)
		
		// Optional: Increase buffers for high-bandwidth media
		// tcp.SetReadBuffer(64 * 1024)
		// tcp.SetWriteBuffer(64 * 1024)
	}
}