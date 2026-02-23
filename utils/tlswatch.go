package utils

import "sync/atomic"

type TLSWatch struct {
	clientAD uint32
	serverAD uint32
	srvHello uint32
}

func (t *TLSWatch) Seen(dir string, b byte) {
	switch b {
	case 0x17: // Application Data
		if dir == "Upstream" {
			atomic.StoreUint32(&t.clientAD, 1)
		} else {
			atomic.StoreUint32(&t.serverAD, 1)
		}
	case 0x16: // Handshake (ClientHello or ServerHello)
		if dir == "Downstream" {
			atomic.StoreUint32(&t.srvHello, 1)
		}
	}
}

func (t *TLSWatch) ServerHelloSeen() bool { return atomic.LoadUint32(&t.srvHello) != 0 }
func (t *TLSWatch) HandshakeFinished() bool {
	return atomic.LoadUint32(&t.clientAD) != 0 && atomic.LoadUint32(&t.serverAD) != 0
}