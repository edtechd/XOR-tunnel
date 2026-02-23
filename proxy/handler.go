package proxy

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"local_proxy/config"
	"local_proxy/tunnel"
	"local_proxy/utils"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// --- IP AUTH CACHE ---
var ipCache = struct {
	sync.RWMutex
	data map[string]time.Time
}{
	data: make(map[string]time.Time),
}

const AuthDuration = 1 * time.Hour

// isIpAuthorized checks if the IP has a valid session
func isIpAuthorized(ip string) bool {
	ipCache.RLock()
	defer ipCache.RUnlock()
	expiry, exists := ipCache.data[ip]
	return exists && time.Now().Before(expiry)
}

// authorizeIp adds/refreshes the IP in the cache
func authorizeIp(ip string) {
	ipCache.Lock()
	defer ipCache.Unlock()
	ipCache.data[ip] = time.Now().Add(AuthDuration)
}

// --- MAIN HANDLER ---

func HandleHTTP(clientConn net.Conn, cfg config.Config) {
	defer clientConn.Close()

	// 1. Extract Client IP (remove port)
	clientIP, _, err := net.SplitHostPort(clientConn.RemoteAddr().String())
	if err != nil {
		return
	}

	// 2. Parse HTTP Request
	// We must read the request to see headers, even if IP is cached
	bufReader := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(bufReader)
	if err != nil {
		return
	}

	// 3. AUTHORIZATION LOGIC
	isCached := isIpAuthorized(clientIP)
	
	// Prepare expected header for comparison
	authPlain := fmt.Sprintf("%s:%s", cfg.AuthUser, cfg.AuthPass)
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(authPlain))

	if !isCached {
		// IP is not in cache (or expired). Check Headers.
		clientHeader := req.Header.Get("Proxy-Authorization")
		
		if clientHeader == expectedAuth {
			// ✅ Success: Add IP to cache so next connections are fast
			authorizeIp(clientIP)
			log.Printf("🔓 Auth Success for IP: %s (Cached for 1h)", clientIP)
		} else {
			// ❌ Failure: Return 407 to prompt browser
			// log.Printf("⛔ Auth required/failed from %s", clientIP)
			resp := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
				"Proxy-Authenticate: Basic realm=\"Secure Proxy\"\r\n" +
				"Content-Length: 0\r\n\r\n"
			clientConn.Write([]byte(resp))
			return
		}
	} else {
		// log.Printf("⚡ Auth bypassed (Cached) for %s", clientIP)
	}

	// Clean up headers before forwarding
	req.Header.Del("Proxy-Authorization")

	// 4. Determine Target
	targetHost := req.URL.Hostname()
	targetPort := req.URL.Port()
	if targetPort == "" {
		if req.Method == http.MethodConnect {
			targetPort = "443"
		} else {
			targetPort = "80"
		}
	}
	destAddr := net.JoinHostPort(targetHost, targetPort)
	log.Printf("🌍 [%s] %s %s", cfg.AuthUser, req.Method, destAddr)

	// 5. Dial Tunnel
	remoteConn, err := tunnel.DialSocksOverXOR(destAddr, cfg.RemoteServer, cfg.TunnelPassword)
	if err != nil {
		log.Printf("❌ Tunnel Dial failed: %v", err)
		fmt.Fprintf(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remoteConn.Close()

	// 6. Respond to Client
	if req.Method == http.MethodConnect {
		clientConn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	} else {
		// For HTTP, forward the request line
		go func() {
			req.Write(remoteConn)
		}()
	}

	// 7. Pipe Data
	var wg sync.WaitGroup
	wg.Add(2)

	proxySrc := io.MultiReader(bufReader, clientConn)

	closeWrite := func(c net.Conn) {
		if tcp, ok := c.(*net.TCPConn); ok {
			tcp.CloseWrite()
		} else {
			c.Close()
		}
	}

	watch := &utils.TLSWatch{}

	// Client -> Remote
	go func() {
		defer wg.Done()
		utils.ProxyPipe(1, "Upstream", remoteConn, proxySrc, nil, watch)
		closeWrite(remoteConn)
	}()

	// Remote -> Client
	go func() {
		defer wg.Done()
		utils.ProxyPipe(1, "Downstream", clientConn, remoteConn, nil, watch)
		closeWrite(clientConn)
	}()

	wg.Wait()
}