package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"local_proxy/utils"
	"net"
	"strconv"
	"time"
)

func DialSocksOverXOR(destAddr, remoteServer, password string) (net.Conn, error) {
	// 1. TCP Connect
	conn, err := net.DialTimeout("tcp4", remoteServer, 10*time.Second)
	if err != nil {
		return nil, err
	}

	// 2. OPTIMIZE TCP (Crucial for WhatsApp/Media)
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)       // Send data immediately
		tcpConn.SetKeepAlive(true)     // Detect dead connections
		tcpConn.SetKeepAlivePeriod(30 * time.Second)
		
		// ❌ REMOVED: Do not manually set Read/Write buffers. 
		// Let the OS auto-tune for best Window Scaling.
	}

	// 3. XOR Handshake (Send Seed)
	seed := make([]byte, 4)
	if _, err := rand.Read(seed); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write(seed); err != nil {
		conn.Close()
		return nil, err
	}

	// 4. Wrap Connection
	passBytes := []byte(password)
	secureConn := &XorNetConn{
		Conn:      conn,
		Decrypter: utils.NewXORCipher(passBytes, seed),
		Encrypter: utils.NewXORCipher(passBytes, seed),
	}

	// 5. SOCKS5 Handshake (Client Side)
	// A. Send Hello
	if _, err := secureConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		secureConn.Close()
		return nil, err
	}

	// B. Read Hello Response
	buf := make([]byte, 2)
	if _, err := io.ReadFull(secureConn, buf); err != nil {
		secureConn.Close()
		return nil, err
	}
	if buf[0] != 5 || buf[1] != 0 {
		secureConn.Close()
		return nil, fmt.Errorf("bad socks auth response")
	}

	// C. Send Connect Request
	host, portStr, _ := net.SplitHostPort(destAddr)
	portInt, _ := strconv.Atoi(portStr)

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, []byte(host)...)

	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(portInt))
	req = append(req, portBytes...)

	if _, err := secureConn.Write(req); err != nil {
		secureConn.Close()
		return nil, err
	}

	// D. Read Connect Response
	respHeader := make([]byte, 4)
	if _, err := io.ReadFull(secureConn, respHeader); err != nil {
		secureConn.Close()
		return nil, err
	}

	if respHeader[1] != 0x00 {
		secureConn.Close()
		return nil, fmt.Errorf("remote socks error status: %d", respHeader[1])
	}

	// Discard bound address info
	switch respHeader[3] {
	case 1: io.CopyN(io.Discard, secureConn, 4+2)
	case 3: 
		l := make([]byte, 1)
		secureConn.Read(l)
		io.CopyN(io.Discard, secureConn, int64(l[0])+2)
	case 4: io.CopyN(io.Discard, secureConn, 16+2)
	}

	return secureConn, nil
}