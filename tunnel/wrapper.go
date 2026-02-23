package tunnel

import (
	"local_proxy/utils"
	"log"
	"net"
)

// XorNetConn wraps a standard net.Conn and adds automatic XOR encryption/decryption
type XorNetConn struct {
	net.Conn
	Decrypter *utils.XORCipher
	Encrypter *utils.XORCipher
}

func (x *XorNetConn) Read(p []byte) (n int, err error) {
	n, err = x.Conn.Read(p)
	if n > 0 {
		x.Decrypter.XOR(p[:n])
	}
	return
}

func (x *XorNetConn) Write(p []byte) (n int, err error) {
	buf := make([]byte, len(p))
	copy(buf, p)
	x.Encrypter.XOR(buf)
	return x.Conn.Write(buf)
}

// CloseWrite attempts to close the write-side of the underlying TCP connection.
// If the connection is not TCP, it logs a warning but DOES NOT close the full connection.
func (x *XorNetConn) CloseWrite() error {
	if tcp, ok := x.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	// DEBUG: Find out what type it actually is
	log.Printf("⚠️ [Wrapper] Could not cast connection to *net.TCPConn. Actual type: %T", x.Conn)
	
	// DANGEROUS FIX: Previously this was x.Conn.Close(). 
	// We removed it because it kills the read-side too.
	// If we can't CloseWrite, we do nothing. The server will eventually timeout 
	// or close when it sends all data.
	return nil
}