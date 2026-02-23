package utils

import (
	"io"
	"log"
	"time"
)

// ProxyPipe copies data from src ➜ dst.
// cipher is OPTIONAL (nil on Server B now, as wrapper handles crypto).
func ProxyPipe(id int, dir string,
	dst io.Writer, src io.Reader,
	cipher *XORCipher,
	tlsWatch *TLSWatch) (int64, error) {

	bufPtr := GetBuffer()
	buf := *bufPtr
	defer PutBuffer(bufPtr)

	var total int64
	firstPkt := true
	ignored := 0
	start := time.Now()

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			if firstPkt {
				firstPkt = false
				// Log the FIRST byte seen. Thanks to CryptoConn wrapper, this is now PLAINTEXT.
				log.Printf("[#%d] %s ▶ first byte 0x%02x len=%d", id, dir, buf[0], nr)
			}

			if tlsWatch != nil {
				before := tlsWatch.HandshakeFinished()
				tlsWatch.Seen(dir, buf[0])
				if !before && tlsWatch.HandshakeFinished() {
					log.Printf("[#%d] ✅ TLS handshake finished", id)
				}
			}

			if cipher != nil {
				cipher.XOR(buf[:nr])
			}

			nw, ew := dst.Write(buf[:nr])
			if ew != nil {
				log.Printf("[#%d] ❌ %s write-err after %dB: %v", id, dir, total, ew)
				return total + int64(nw), ew
			}
			total += int64(nw)
		}

		if er != nil {
			if er == io.EOF {
				// 1. Normal Case: Handshake Done -> Propagate EOF
				if tlsWatch != nil && tlsWatch.HandshakeFinished() {
					log.Printf("[#%d] %s ▶ EOF (propagated) %dB age=%s", 
						id, dir, total, time.Since(start).Truncate(time.Millisecond))
					return total, nil
				}

				// 2. WhatsApp Case: Upstream EOF allowed after we saw ServerHello
				if dir == "Upstream" && tlsWatch != nil && tlsWatch.ServerHelloSeen() {
					log.Printf("[#%d] %s ▶ EOF (propagated, ServerHello seen)", id, dir)
					return total, nil
				}

				// 3. Premature EOF: Ignore momentarily
				ignored++
				if ignored < 2 { 
					log.Printf("[#%d] %s ▶ early EOF ignored (waiting for handshake)", id, dir)
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			
			log.Printf("[#%d] ❌ %s read-err after %dB: %v", id, dir, total, er)
			return total, er
		}
	}
}