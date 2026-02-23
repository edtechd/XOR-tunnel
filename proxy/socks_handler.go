package proxy

import (
	"encoding/binary"
	"io"
	"local_proxy/config"
	"local_proxy/tunnel"
	"local_proxy/utils"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

var globalConnID uint64

// HandleSOCKS5 handles incoming SOCKS5 connections
func HandleSOCKS5(clientConn net.Conn, cfg config.Config) {
	// Generate ID
	id := int(atomic.AddUint64(&globalConnID, 1))

	defer clientConn.Close()
	remoteAddr := clientConn.RemoteAddr().String()
	clientIP, _, _ := net.SplitHostPort(remoteAddr)

	log.Printf("[#%d] 🔌 [SOCKS5][%s] New connection", id, remoteAddr)

	// --- STEP 1: NEGOTIATION ---
	buf := make([]byte, 256)
	
	// Read Version + NMethods
	if _, err := io.ReadFull(clientConn, buf[:2]); err != nil {
		return
	}
	ver := buf[0]
	nMethods := int(buf[1])

	if ver != 5 {
		log.Printf("❌ [SOCKS5] Invalid Version: %x", ver)
		return 
	}

	// Read Methods
	methods := buf[:nMethods]
	if _, err := io.ReadFull(clientConn, methods); err != nil {
		return
	}

	// Check what the client supports
	supportsNoAuth := false
	supportsUserPass := false
	for _, m := range methods {
		if m == 0x00 { supportsNoAuth = true }
		if m == 0x02 { supportsUserPass = true }
	}

	// AUTH DECISION LOGIC:
	// 1. Is it Localhost? (127.0.0.1 or ::1)
	// 2. Is it in our Auth Cache (from HTTP Proxy)?
	isLocal := (clientIP == "127.0.0.1" || clientIP == "::1")
	isCached := isIpAuthorized(clientIP) // This function is available from handler.go (same package)

	shouldBypass := (isLocal || isCached) && supportsNoAuth

	if shouldBypass {
		// ✅ Allow No-Auth for Localhost/Cached IP
		// log.Printf("⚡ [SOCKS5] Bypassing Auth for trusted IP: %s", clientIP)
		clientConn.Write([]byte{0x05, 0x00}) // Select Method 0x00 (No Auth)
		// Skip authentication step, jump straight to Request
		handleSocksRequest(id, clientConn, cfg, remoteAddr)
		return
	}

	// If we can't bypass, we MUST have User/Pass method available
	if !supportsUserPass {
		log.Printf("⛔ [SOCKS5][%s] Client only supports No-Auth (0x00), but IP is not authorized.", remoteAddr)
		clientConn.Write([]byte{0x05, 0xFF}) // No Acceptable Methods
		return
	}

	// Select Method 0x02 (User/Pass)
	clientConn.Write([]byte{0x05, 0x02})

	// --- STEP 2: AUTHENTICATION ---
	if !performSocksAuth(clientConn, cfg, remoteAddr) {
		return
	}

	// If Auth succeeded, add to cache for future consistency
	authorizeIp(clientIP)

	// --- STEP 3: REQUEST ---
	handleSocksRequest(id, clientConn, cfg, remoteAddr)
}

// performSocksAuth handles the RFC 1929 Username/Password sub-negotiation
func performSocksAuth(conn net.Conn, cfg config.Config, remoteAddr string) bool {
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil { return false }
	
	if header[0] != 0x01 { return false } // Auth Ver must be 1

	uLen := int(header[1])
	userBuf := make([]byte, uLen)
	if _, err := io.ReadFull(conn, userBuf); err != nil { return false }
	username := string(userBuf)

	if _, err := io.ReadFull(conn, header[:1]); err != nil { return false }
	pLen := int(header[0])
	passBuf := make([]byte, pLen)
	if _, err := io.ReadFull(conn, passBuf); err != nil { return false }
	password := string(passBuf)

	if username != cfg.AuthUser || password != cfg.AuthPass {
		log.Printf("⛔ [SOCKS5][%s] Auth Failed", remoteAddr)
		conn.Write([]byte{0x01, 0x01}) // Failure
		return false
	}

	conn.Write([]byte{0x01, 0x00}) // Success
	log.Printf("🔓 [SOCKS5][%s] Auth Success", remoteAddr)
	return true
}

// handleSocksRequest handles the actual CONNECT command and piping
func handleSocksRequest(id int, clientConn net.Conn, cfg config.Config, remoteAddr string) {
	buf := make([]byte, 260)

	// Read Request Header
	if _, err := io.ReadFull(clientConn, buf[:4]); err != nil { return }
	cmd := buf[1]
	atyp := buf[3]

	if cmd != 1 { 
		clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var destAddr string
	switch atyp {
	case 1: // IPv4
		if _, err := io.ReadFull(clientConn, buf[:4]); err != nil { return }
		destAddr = net.IP(buf[:4]).String()
	case 3: // Domain
		if _, err := io.ReadFull(clientConn, buf[:1]); err != nil { return }
		addrLen := int(buf[0])
		if _, err := io.ReadFull(clientConn, buf[:addrLen]); err != nil { return }
		destAddr = string(buf[:addrLen])
	case 4: // IPv6
		if _, err := io.ReadFull(clientConn, buf[:16]); err != nil { return }
		destAddr = net.IP(buf[:16]).String()
	}

	if _, err := io.ReadFull(clientConn, buf[:2]); err != nil { return }
	portVal := binary.BigEndian.Uint16(buf[:2])
	destAddr = net.JoinHostPort(destAddr, strconv.Itoa(int(portVal)))

	log.Printf("[#%d] 🌍 [SOCKS5] Target: %s", id, destAddr)

	// --- TUNNELING ---
	remoteConn, err := tunnel.DialSocksOverXOR(destAddr, cfg.RemoteServer, cfg.TunnelPassword)
	if err != nil {
		log.Printf("[#%d] ❌ Tunnel Dial failed: %v", id, err)
		clientConn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remoteConn.Close()

	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		log.Printf("[#%d] ❌ Failed to write SOCKS success to client: %v", id, err)
		return
	}

	// --- PIPING ---
	var wg sync.WaitGroup
	wg.Add(2)

	closeWrite := func(c net.Conn) {
		if tcp, ok := c.(*net.TCPConn); ok {
			tcp.CloseWrite()
			return
		}
		if xor, ok := c.(*tunnel.XorNetConn); ok {
			xor.CloseWrite()
			return
		}
	}
	
    watch := &utils.TLSWatch{}

	// 1. Phone -> Tunnel (Upstream)
	go func() {
		defer wg.Done()
		// New Signature: ProxyPipe(id, dir, dst, src, cipher)
        sent, err := utils.ProxyPipe(id, "Upstream", remoteConn, clientConn, nil, watch)
		if err != nil && err != io.EOF {
			log.Printf("[#%d] ⚠️  [SOCKS5] Upstream Error: %v", id, err)
		} else {
			log.Printf("[#%d] ⬆️  [SOCKS5] Upstream sent %d bytes", id, sent)
		}
		closeWrite(remoteConn)
	}()

	// 2. Tunnel -> Phone (Downstream)
	go func() {
		defer wg.Done()
        sent, err := utils.ProxyPipe(id, "Downstream", clientConn, remoteConn, nil, watch)
		if err != nil && err != io.EOF {
			if !strings.Contains(err.Error(), "closed network connection") {
				log.Printf("[#%d] ⚠️  [SOCKS5] Client Error: %v", id, err)
			}
		} else {
			log.Printf("[#%d] ⬇️  [SOCKS5] Downstream sent %d bytes", id, sent)
		}
		closeWrite(clientConn)
	}()

	wg.Wait()
}