package main

import (
	"encoding/json"
	"local_proxy/config"
	"local_proxy/proxy"
	"local_proxy/utils"
	"log"
	"net"
	"os"
	"sync"
)

func main() {
	// 1. Load Config
	file, err := os.Open("config.json")
	if err != nil {
		log.Fatalf("❌ Could not open config.json: %v", err)
	}
	defer file.Close()

	var cfg config.Config
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&cfg); err != nil {
		log.Fatalf("❌ Could not parse config.json: %v", err)
	}

	var wg sync.WaitGroup

	// 2. Start HTTP Proxy Listener
	if cfg.LocalPort != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := net.Listen("tcp", cfg.LocalPort)
			if err != nil {
				log.Fatalf("❌ HTTP Listen error on %s: %v", cfg.LocalPort, err)
			}
			log.Printf("✅ Local HTTP Proxy listening on %s", cfg.LocalPort)
			
			for {
				conn, err := l.Accept()
				if err != nil {
					log.Printf("HTTP Accept error: %v", err)
					continue
				}
				utils.ConfigureTCP(conn)
				go proxy.HandleHTTP(conn, cfg)
			}
		}()
	}

	// 3. Start SOCKS5 Proxy Listener
	if cfg.LocalSocksPort != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l, err := net.Listen("tcp", cfg.LocalSocksPort)
			if err != nil {
				log.Fatalf("❌ SOCKS5 Listen error on %s: %v", cfg.LocalSocksPort, err)
			}
			log.Printf("✅ Local SOCKS5 Proxy listening on %s", cfg.LocalSocksPort)
			
			for {
				conn, err := l.Accept()
				if err != nil {
					log.Printf("SOCKS5 Accept error: %v", err)
					continue
				}
				utils.ConfigureTCP(conn)
				go proxy.HandleSOCKS5(conn, cfg)
			}
		}()
	}

	// 4. Wait forever (unless no ports configured)
	if cfg.LocalPort == "" && cfg.LocalSocksPort == "" {
		log.Fatal("❌ No local ports configured (local_port or local_socks_port)")
	}
	
	log.Printf("🔒 Auth User: %s", cfg.AuthUser)
	wg.Wait()
}