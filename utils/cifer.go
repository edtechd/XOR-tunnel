package utils

type XORCipher struct {
	Key     []byte
	Seed    []byte
	KeyLen  int
	SeedLen int
	Pos     int
}

func NewXORCipher(key, seed []byte) *XORCipher {
	return &XORCipher{
		Key:     key,
		Seed:    seed,
		KeyLen:  len(key),
		SeedLen: len(seed),
		Pos:     0,
	}
}

// XOR modifies buf in-place
func (c *XORCipher) XOR(buf []byte) {
	for i := 0; i < len(buf); i++ {
		k := c.Key[c.Pos%c.KeyLen]
		s := c.Seed[c.Pos%c.SeedLen]
		buf[i] = buf[i] ^ k ^ s
		c.Pos++
	}
}