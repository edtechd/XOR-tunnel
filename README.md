# Secure XOR Proxy Chain

A lightweight, secure proxy system designed to tunnel HTTP and SOCKS5 traffic through an obfuscated XOR connection. 


## Features

*   **Traffic Obfuscation**: Uses a custom XOR-based cipher to mask traffic between the local machine and the remote server, preventing identification as standard SOCKS/HTTP traffic.
*   **Dual Mode Listener**: The local client acts as both an **HTTP Proxy** and a **SOCKS5 Proxy** simultaneously.
*   **Local Authentication**: Supports Basic Authentication for local connections to prevent unauthorized usage.
*   **Optimized Performance**: Tuned TCP parameters (NoDelay, KeepAlive) for low-latency connections (optimized for browsing and media streaming).
*   **Cross-Platform**: Written in Go, compiles easily for Windows, Linux, and macOS.

## Architecture

1.  **Local Client (Server A)**: Runs on your local machine. Accepts standard HTTP/SOCKS5 connections from your browser or applications.
2.  **Secure Tunnel**: Traffic is encrypted (XOR) and forwarded to the remote server.
3.  **Remote Server (Server B)**: Runs on a VPS/Cloud server. Decrypts the traffic and forwards it to the destination (Internet).

## Prerequisites

*   **Go 1.19** or higher installed on your build machine.
*   A remote server (VPS) to host the exit node (Server B).

## Build Instructions

You can compile binaries for your specific operating systems using the commands below.

### Build the Remote Server

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build remote_server.go
```

### Build for Windows (Local Client)
If you are running the client on a Windows machine:

```bash
# Build the Local Client
go build local_http_proxy.go
```

---

## Configuration

The system requires two configuration files: one for the **Remote Server** and one for the **Local Client**.

### 1. Remote Server Configuration
Create a file named `config_remote.json` next to your server binary.

```json
{
  "listen_port": ":8081",
  "password": "YourStrongTunnelPassword"
}
```

| Field | Description |
| :--- | :--- |
| `listen_port` | The TCP port the remote server will listen on (e.g., `:8081`). Ensure this port is open in your firewall. |
| `password` | A strong shared secret used to generate the XOR keys. **Must match the client config.** |

### 2. Local Client Configuration
Create a file named `config.json` next to your client binary.

```json
{
  "local_port": ":3105",
  "local_socks_port": ":3106",
  "remote_server": "x.x.x.x:8081",
  "tunnel_password": "YourStrongTunnelPassword",
  "auth_user": "myuser",
  "auth_pass": "mypass"
}
```

| Field | Description |
| :--- | :--- |
| `local_port` | Port for the Local **HTTP** Proxy listener (e.g., `:3105`). |
| `local_socks_port` | Port for the Local **SOCKS5** Proxy listener (e.g., `:3106`). |
| `remote_server` | The IP address and port of your **Remote Server** (e.g., `123.45.67.89:8081`). |
| `tunnel_password` | The shared secret. **Must match `password` in `config_remote.json`.** |
| `auth_user` | Username required for your browser/apps to connect to this local proxy. |
| `auth_pass` | Password required for your browser/apps to connect to this local proxy. |

---

## How to Run

### Step 1: Start the Remote Server
Upload the `server` binary and `config_remote.json` to your VPS.

```bash
# Allow execution
chmod +x remote_server

# Run in background (example using nohup)
nohup ./remote_server &
```

### Step 2: Start the Local Client
On your local computer, ensure `config.json` is configured correctly.

**Windows:**
Double-click `client_windows.exe` or run via Command Prompt:
```cmd
local_proxy.exe
```

### Step 3: Configure Your Browser
1.  Open your browser proxy settings (or use an extension like SwitchyOmega).
2.  Set the proxy to:
    *   **Protocol**: SOCKS5 (or HTTP)
    *   **Host**: `127.0.0.1` (localhost)
    *   **Port**: `3106` (for SOCKS5) or `3105` (for HTTP)
3.  When prompted for credentials, enter the `auth_user` and `auth_pass` defined in your `config.json`.

---

## License

Distributed under the MIT License. See `LICENSE` for more information.

**Disclaimer**: This software is for educational purposes and personal network security. The authors are not responsible for misuse.