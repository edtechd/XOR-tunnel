package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"local_proxy/utils"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	BufSize = 32 * 1024
)

// ServerConfig holds the configuration loaded from JSON
type ServerConfig struct {
	ListenPort string `json:"listen_port"`
	Password   string `json:"password"`
}

var connIdCounter uint64

// CryptoConn wraps a net.Conn and performs XOR encryption/decryption transparently.
type CryptoConn struct {
	net.Conn
	Dec *utils.XORCipher
	Enc *utils.XORCipher
}

func (c *CryptoConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 {
		c.Dec.XOR(b[:n]) // Decrypt in-place immediately after reading
	}
	return
}

func (c *CryptoConn) Write(b []byte) (n int, err error) {
	// We must not modify 'b' in place as it might be used by the caller logs.
	// Copy to a temp buffer, Encrypt, then Write.
	buf := make([]byte, len(b))
	copy(buf, b)
	c.Enc.XOR(buf)
	return c.Conn.Write(buf)
}

func (c *CryptoConn) CloseWrite() error {
	if tcp, ok := c.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return nil
}

func main() {
	// 1. Load Configuration
	configFile, err := os.Open("config_remote.json")
	if err != nil {
		log.Fatalf("вќЊ Could not open config_remote.json: %v", err)
	}
	defer configFile.Close()

	var cfg ServerConfig
	decoder := json.NewDecoder(configFile)
	if err := decoder.Decode(&cfg); err != nil {
		log.Fatalf("вќЊ Could not parse config_remote.json: %v", err)
	}

	if cfg.ListenPort == "" || cfg.Password == "" {
		log.Fatal("вќЊ config_remote.json must contain 'listen_port' and 'password'")
	}

	// 2. Start Listener
	l, err := net.Listen("tcp", cfg.ListenPort)
	if err != nil {
		log.Fatalf("вќЊ Listen error: %v", err)
	}
	log.Printf("рџљЂ Remote Server B (Fixed Crypto) listening on %s", cfg.ListenPort)

	for {
		conn, err := l.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		utils.ConfigureTCP(conn)
		id := atomic.AddUint64(&connIdCounter, 1)
		
		// Pass the configured password to the handler
		go handleConn(conn, int(id), cfg.Password)
	}
}

func handleConn(rawConn net.Conn, id int, password string) {
	// 1. Handshake Phase (Raw Socket)
	// We read the seed and setup crypto BEFORE wrapping the connection.

	seedBuf := make([]byte, 4)
	if _, err := io.ReadFull(rawConn, seedBuf); err != nil {
		rawConn.Close()
		return
	}

	// Setup Ciphers using the password passed from Config
	decrypter := utils.NewXORCipher([]byte(password), seedBuf)
	encrypter := utils.NewXORCipher([]byte(password), seedBuf)

	// Create Wrapper
	// From now on, reading from 'conn' gives Plaintext, writing to 'conn' sends Ciphertext.
	conn := &CryptoConn{
		Conn: rawConn,
		Dec:  decrypter,
		Enc:  encrypter,
	}

	defer func() {
		conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		io.Copy(io.Discard, conn)
		conn.Close()
	}()

	clientAddr := rawConn.RemoteAddr().String()
	hBuf := make([]byte, 1024)

	// SOCKS5 Negotiation (Now purely Plaintext operations)
	if _, err := io.ReadFull(conn, hBuf[:2]); err != nil {
		return
	} // Ver+NMethods
	nMethods := int(hBuf[1])
	if _, err := io.ReadFull(conn, hBuf[:nMethods]); err != nil {
		return
	} // Methods
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	} // Select NoAuth

	// Request
	if _, err := io.ReadFull(conn, hBuf[:4]); err != nil {
		return
	} // Ver+Cmd+Rsv+Atyp

	var dest string
	switch hBuf[3] { // ATYP
	case 1: // IPv4
		if _, err := io.ReadFull(conn, hBuf[:4]); err != nil {
			return
		}
		dest = net.IP(hBuf[:4]).String()
	case 3: // Domain
		if _, err := io.ReadFull(conn, hBuf[:1]); err != nil {
			return
		}
		dLen := int(hBuf[0])
		if _, err := io.ReadFull(conn, hBuf[:dLen]); err != nil {
			return
		}
		dest = string(hBuf[:dLen])
	case 4: // IPv6
		if _, err := io.ReadFull(conn, hBuf[:16]); err != nil {
			return
		}
		dest = net.IP(hBuf[:16]).String()
	}

	if _, err := io.ReadFull(conn, hBuf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(hBuf[:2])
	destAddr := fmt.Sprintf("%s:%d", dest, port)

	log.Printf("[#%d] [%s] рџ”— Dialing: %s", id, clientAddr, destAddr)

	target, err := net.DialTimeout("tcp4", destAddr, 10*time.Second)
	if err != nil {
		log.Printf("[#%d] вќЊ Dial failed: %v", id, err)
		return
	}
	utils.ConfigureTCP(target)

	defer func() {
		target.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		io.Copy(io.Discard, target)
		target.Close()
	}()

	// Reply Success
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	// --- PIPING ---
	watch := &utils.TLSWatch{}
	var wg sync.WaitGroup
	wg.Add(2)

	closeWrite := func(c interface{}) {
		if cc, ok := c.(*CryptoConn); ok {
			cc.CloseWrite()
		} else if tcp, ok := c.(*net.TCPConn); ok {
			tcp.CloseWrite()
		}
	}

	// 1. Client (Plain via Wrapper) -> Target (Plain)
	go func() {
		defer wg.Done()
		// Cipher is NIL because 'conn' wrapper handles it. ProxyPipe sees Plaintext.
		_, err := utils.ProxyPipe(id, "Upstream", target, conn, nil, watch)
		if err != nil && err != io.EOF {
			log.Printf("[#%d] вљ пёЏ Upstream Error: %v", id, err)
			target.Close()
		} else {
			closeWrite(target)
		}
	}()

	// 2. Target (Plain) -> Client (Plain via Wrapper)
	go func() {
		defer wg.Done()
		_, err := utils.ProxyPipe(id, "Downstream", conn, target, nil, watch)
		if err != nil && err != io.EOF {
			log.Printf("[#%d] вљ пёЏ Downstream Error: %v", id, err)
			conn.Close()
		} else {
			closeWrite(conn)
		}
	}()

	wg.Wait()
}
