package config

type Config struct {
	LocalPort      string `json:"local_port"`
	LocalSocksPort string `json:"local_socks_port"`
	RemoteServer   string `json:"remote_server"`
	TunnelPassword string `json:"tunnel_password"`
	AuthUser       string `json:"auth_user"`
	AuthPass       string `json:"auth_pass"`
}
