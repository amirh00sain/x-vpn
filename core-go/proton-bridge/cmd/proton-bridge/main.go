package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ProtonMail/go-srp"
	"github.com/ProtonVPN/go-vpn-lib/ed25519"
	"golang.org/x/net/proxy"
)

const (
	bridgeVersion   = "1.0.1"
	protonAPIBase   = "https://vpn-api.proton.me"
	protonAppVer    = "linux-vpn@6.3.0"
	protonUserAgent = "ProtonVPN/6.3.0 (Linux; pnifox)"
)

var stealthSNIs = []string{
	"www.cloudflare.com",
	"www.microsoft.com",
	"cdn.jsdelivr.net",
	"www.apple.com",
	"ajax.googleapis.com",
}

type protonSession struct {
	Username     string    `json:"username"`
	UID          string    `json:"uid"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	MaxTier      int       `json:"max_tier"`
	PlanName     string    `json:"plan_name"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type wgCertCache struct {
	PrivateKeyBase64 string    `json:"private_key_base64"`
	PublicKeyPEM     string    `json:"public_key_pem"`
	CertificatePEM   string    `json:"certificate_pem"`
	ExpiresAt        time.Time `json:"expires_at"`
}

type cachedServer struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Country     string  `json:"country"`
	City        string  `json:"city"`
	Tier        int     `json:"tier"`
	Load        int     `json:"load"`
	Score       float64 `json:"score"`
	EntryIP     string  `json:"entry_ip"`
	StealthIP   string  `json:"stealth_ip"`
	StealthPort int     `json:"stealth_port"`
	PublicKey   string  `json:"public_key"`
}

type serverCacheFile struct {
	UpdatedAt time.Time      `json:"updated_at"`
	Servers   []cachedServer `json:"servers"`
}

type apiClient struct {
	http   *http.Client
	uid    string
	token  string
	appVer string
}

func newAPIClient(proxyRaw string) (*apiClient, error) {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if p := strings.TrimSpace(proxyRaw); p != "" {
		u, err := url.Parse(p)
		if err != nil {
			return nil, fmt.Errorf("invalid api-proxy %q: %w", p, err)
		}
		if strings.HasPrefix(strings.ToLower(u.Scheme), "socks") {
			d, err := proxy.FromURL(u, proxy.Direct)
			if err != nil {
				return nil, fmt.Errorf("socks proxy setup: %w", err)
			}
			tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return d.Dial(network, addr)
			}
		} else {
			tr.Proxy = http.ProxyURL(u)
		}
	} else {
		tr.Proxy = http.ProxyFromEnvironment
	}
	return &apiClient{
		http:   &http.Client{Transport: tr, Timeout: 30 * time.Second},
		appVer: protonAppVer,
	}, nil
}

func (c *apiClient) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var body io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, protonAPIBase+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
	req.Header.Set("x-pm-appversion", c.appVer)
	req.Header.Set("User-Agent", protonUserAgent)
	if c.uid != "" {
		req.Header.Set("x-pm-uid", c.uid)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	var base struct {
		Code  int    `json:"Code"`
		Error string `json:"Error"`
	}
	_ = json.Unmarshal(raw, &base)
	if resp.StatusCode >= 400 || (base.Code != 0 && base.Code != 1000 && base.Code != 1001) {
		msg := base.Error
		if msg == "" {
			msg = string(raw)
		}
		return fmt.Errorf("proton api %s (HTTP %d, code %d): %s", path, resp.StatusCode, base.Code, msg)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (c *apiClient) login(ctx context.Context, username, password, totp string) (*protonSession, error) {
	var info struct {
		Version         int    `json:"Version"`
		Modulus         string `json:"Modulus"`
		ServerEphemeral string `json:"ServerEphemeral"`
		Salt            string `json:"Salt"`
		SRPSession      string `json:"SRPSession"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/core/v4/auth/info", map[string]any{"Username": username}, &info); err != nil {
		return nil, fmt.Errorf("auth/info: %w", err)
	}
	auth, err := srp.NewAuth(info.Version, username, []byte(password), info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return nil, fmt.Errorf("srp init: %w", err)
	}
	proofs, err := auth.GenerateProofs(2048)
	if err != nil {
		return nil, fmt.Errorf("srp proofs: %w", err)
	}
	var authResp struct {
		UID          string   `json:"UID"`
		AccessToken  string   `json:"AccessToken"`
		RefreshToken string   `json:"RefreshToken"`
		ServerProof  string   `json:"ServerProof"`
		Scope        string   `json:"Scope"`
		Scopes       []string `json:"Scopes"`
		TwoFA        struct {
			Enabled int `json:"Enabled"`
		} `json:"2FA"`
	}
	req := map[string]any{
		"Username":        username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/core/v4/auth", req, &authResp); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	expected := base64.StdEncoding.EncodeToString(proofs.ExpectedServerProof)
	if authResp.ServerProof != expected {
		return nil, errors.New("proton server proof mismatch")
	}
	c.uid = authResp.UID
	c.token = authResp.AccessToken

	needs2FA := authResp.TwoFA.Enabled != 0 && !strings.Contains(authResp.Scope, "vpn")
	if needs2FA {
		if strings.TrimSpace(totp) == "" {
			return nil, errors.New("2FA required: pass --totp <code>")
		}
		if err := c.doJSON(ctx, http.MethodPost, "/core/v4/auth/2fa", map[string]any{"TwoFactorCode": strings.TrimSpace(totp)}, nil); err != nil {
			return nil, fmt.Errorf("2fa: %w", err)
		}
	}

	var vpnInfo struct {
		VPN struct {
			PlanName string `json:"PlanName"`
			MaxTier  int    `json:"MaxTier"`
		} `json:"VPN"`
	}
	_ = c.doJSON(ctx, http.MethodGet, "/vpn/v2", nil, &vpnInfo)
	plan := vpnInfo.VPN.PlanName
	if plan == "" {
		plan = "free"
	}
	return &protonSession{
		Username:     username,
		UID:          authResp.UID,
		AccessToken:  authResp.AccessToken,
		RefreshToken: authResp.RefreshToken,
		MaxTier:      vpnInfo.VPN.MaxTier,
		PlanName:     plan,
		UpdatedAt:    time.Now().UTC(),
	}, nil
}

func (c *apiClient) requestCert(ctx context.Context) (*wgCertCache, error) {
	kp, err := ed25519.NewKeyPair()
	if err != nil {
		return nil, fmt.Errorf("ed25519 keygen: %w", err)
	}
	pubPEM, err := kp.PublicKeyPKIXPem()
	if err != nil {
		return nil, fmt.Errorf("pubkey pem: %w", err)
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "device"
	}
	var resp struct {
		Certificate    string `json:"Certificate"`
		ExpirationTime int64  `json:"ExpirationTime"`
	}
	req := map[string]any{
		"ClientPublicKey":     pubPEM,
		"ClientPublicKeyMode": "EC",
		"Mode":                "persistent",
		"DeviceName":          "pnifox-" + host,
		"Duration":            "10080 min",
		"Features":            map[string]any{"bouncing": "0"},
	}
	if err := c.doJSON(ctx, http.MethodPost, "/vpn/v1/certificate", req, &resp); err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	exp := time.Unix(resp.ExpirationTime, 0).UTC()
	if resp.ExpirationTime == 0 {
		exp = time.Now().UTC().Add(6 * 24 * time.Hour)
	}
	return &wgCertCache{
		PrivateKeyBase64: kp.ToX25519Base64(),
		PublicKeyPEM:     pubPEM,
		CertificatePEM:   resp.Certificate,
		ExpiresAt:        exp,
	}, nil
}

func (c *apiClient) fetchServers(ctx context.Context, maxTier int) ([]cachedServer, error) {
	var resp struct {
		LogicalServers []struct {
			ID          string  `json:"ID"`
			Name        string  `json:"Name"`
			ExitCountry string  `json:"ExitCountry"`
			City        string  `json:"City"`
			Tier        int     `json:"Tier"`
			Load        int     `json:"Load"`
			Score       float64 `json:"Score"`
			Status      int     `json:"Status"`
			Servers     []struct {
				EntryIP          string `json:"EntryIP"`
				X25519PublicKey  string `json:"X25519PublicKey"`
				Status           int    `json:"Status"`
				EntryPerProtocol map[string]struct {
					IPv4  string `json:"IPv4"`
					Ports []int  `json:"Ports"`
				} `json:"EntryPerProtocol"`
			} `json:"Servers"`
		} `json:"LogicalServers"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/vpn/v1/logicals", nil, &resp); err != nil {
		return nil, fmt.Errorf("logicals: %w", err)
	}
	var out []cachedServer
	for _, ls := range resp.LogicalServers {
		if ls.Status != 1 || ls.Tier > maxTier {
			continue
		}
		for _, srv := range ls.Servers {
			if srv.Status != 1 || srv.X25519PublicKey == "" || srv.EntryIP == "" {
				continue
			}
			stealthIP := srv.EntryIP
			stealthPort := 443
			if ep, ok := srv.EntryPerProtocol["WireGuardTLS"]; ok {
				if ep.IPv4 != "" {
					stealthIP = ep.IPv4
				}
				if len(ep.Ports) > 0 && ep.Ports[0] > 0 {
					stealthPort = ep.Ports[0]
				}
			}
			out = append(out, cachedServer{
				ID:          ls.ID,
				Name:        ls.Name,
				Country:     ls.ExitCountry,
				City:        ls.City,
				Tier:        ls.Tier,
				Load:        ls.Load,
				Score:       ls.Score,
				EntryIP:     srv.EntryIP,
				StealthIP:   stealthIP,
				StealthPort: stealthPort,
				PublicKey:   srv.X25519PublicKey,
			})
			break
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score < out[j].Score
		}
		return out[i].Load < out[j].Load
	})
	return out, nil
}

func buildSingBoxWireGuardConfig(srv cachedServer, privKey, peerAddr string, peerPort, socksPort, mtu int) ([]byte, error) {
	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{
					"tag":    "proton-dns",
					"type":   "udp",
					"server": "10.2.0.1",
					"detour": "proton-wg",
				},
			},
			"strategy": "ipv4_only",
			"final":    "proton-dns",
		},
		"inbounds": []map[string]any{
			{
				"type":        "socks",
				"tag":         "socks-in",
				"listen":      "127.0.0.1",
				"listen_port": socksPort,
			},
		},
		"endpoints": []map[string]any{
			{
				"type":        "wireguard",
				"tag":         "proton-wg",
				"mtu":         mtu,
				"address":     []string{"10.2.0.2/32"},
				"private_key": privKey,
				"peers": []map[string]any{
					{
						"address":     peerAddr,
						"port":        peerPort,
						"public_key":  srv.PublicKey,
						"allowed_ips": []string{"0.0.0.0/0", "::/0"},
						"persistent_keepalive_interval": 25,
					},
				},
			},
		},
		"outbounds": []map[string]any{
			{"type": "direct", "tag": "direct"},
		},
		"route": map[string]any{
			"final": "proton-wg",
			"rules": []map[string]any{
				{"action": "sniff"},
				{
					"ip_is_private": true,
					"outbound":      "direct",
				},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func runStealthBridge(ctx context.Context, serverIP string, port int, sni, dialProxy string) (int, <-chan error, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return 0, nil, err
	}
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	if sni == "" && strings.TrimSpace(dialProxy) == "" {
		sni = stealthSNIs[0]
		if ip := net.ParseIP(serverIP).To4(); ip != nil {
			idx := (int(ip[2])*256 + int(ip[3])) % len(stealthSNIs)
			sni = stealthSNIs[idx]
		}
	}
	target := fmt.Sprintf("%s:%d", serverIP, port)
	dialTLS := func(dialCtx context.Context) (*tls.Conn, *FrameWriter, *FrameReader, error) {
		var raw net.Conn
		var err error
		if dp := strings.TrimSpace(dialProxy); dp != "" {
			u, perr := url.Parse(dp)
			if perr != nil {
				return nil, nil, nil, fmt.Errorf("invalid dial-proxy: %w", perr)
			}
			d, derr := proxy.FromURL(u, &net.Dialer{Timeout: 8 * time.Second})
			if derr != nil {
				return nil, nil, nil, fmt.Errorf("dial-proxy setup: %w", derr)
			}
			if cd, ok := d.(proxy.ContextDialer); ok {
				raw, err = cd.DialContext(dialCtx, "tcp", target)
			} else {
				raw, err = d.Dial("tcp", target)
			}
		} else {
			raw, err = (&net.Dialer{Timeout: 4 * time.Second}).DialContext(dialCtx, "tcp", target)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		if tcp, ok := raw.(*net.TCPConn); ok {
			_ = tcp.SetNoDelay(true)
			_ = tcp.SetKeepAlive(true)
		}
		tc := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, ServerName: sni})
		_ = tc.SetDeadline(time.Now().Add(8 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = tc.Close()
			return nil, nil, nil, err
		}
		_ = tc.SetDeadline(time.Time{})
		time.Sleep(100 * time.Millisecond)
		return tc, NewFrameWriter(tc), NewFrameReader(tc), nil
	}

	tc, fw, fr, err := dialTLS(ctx)
	if err != nil {
		_ = udpConn.Close()
		return 0, nil, fmt.Errorf("stealth TLS dial %s (sni=%s): %w", target, sni, err)
	}

	errCh := make(chan error, 1)
	var peerMu sync.RWMutex
	var lastPeer *net.UDPAddr

	var connMu sync.Mutex
	curConn, curW, curR := tc, fw, fr

	reconnect := func() error {
		connMu.Lock()
		defer connMu.Unlock()
		if curConn != nil {
			_ = curConn.Close()
		}
		nc, nw, nr, err := dialTLS(context.Background())
		if err != nil {
			return err
		}
		curConn, curW, curR = nc, nw, nr
		return nil
	}

	go func() {
		<-ctx.Done()
		_ = udpConn.Close()
		connMu.Lock()
		if curConn != nil {
			_ = curConn.Close()
		}
		connMu.Unlock()
	}()

	var txCount, rxCount int
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				errCh <- err
				return
			}
			peerMu.Lock()
			lastPeer = addr
			peerMu.Unlock()

			connMu.Lock()
			w := curW
			connMu.Unlock()
			if err := w.WritePacket(buf[:n]); err != nil {
				fmt.Fprintf(os.Stderr, "[stealth-tx-err] %s: %v\n", target, err)
				if recErr := reconnect(); recErr == nil {
					connMu.Lock()
					_ = curW.WritePacket(buf[:n])
					connMu.Unlock()
				}
			} else {
				txCount++
				if txCount <= 20 {
					fmt.Fprintf(os.Stderr, "[stealth-tx] %s pkt#%d len=%d wgType=%d\n", target, txCount, n, buf[0])
				}
			}
		}
	}()

	go func() {
		buf := make([]byte, 65535)
		for {
			connMu.Lock()
			r := curR
			connMu.Unlock()
			n, err := r.ReadPacket(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				fmt.Fprintf(os.Stderr, "[stealth-rx-err] %s: %v\n", target, err)
				time.Sleep(500 * time.Millisecond)
				_ = reconnect()
				continue
			}
			rxCount++
			if rxCount <= 20 {
				fmt.Fprintf(os.Stderr, "[stealth-rx] %s pkt#%d len=%d wgType=%d\n", target, rxCount, n, buf[0])
			}
			peerMu.RLock()
			p := lastPeer
			peerMu.RUnlock()
			if p != nil {
				_, _ = udpConn.WriteToUDP(buf[:n], p)
			}
		}
	}()

	return localPort, errCh, nil
}

func buildSingBoxWarpWGConfig(srv cachedServer, privKeyB64 string, warpSocksPort, localSocksPort, mtu int, schema string) ([]byte, error) {
	if mtu <= 0 {
		mtu = 1180
	}
	if warpSocksPort <= 0 {
		warpSocksPort = 10850
	}
	var dnsServer map[string]any
	if strings.EqualFold(strings.TrimSpace(schema), "v11") {
		dnsServer = map[string]any{
			"tag":     "cf-dns-tcp",
			"address": "tcp://1.1.1.1",
			"detour":  "proton-wg",
		}
	} else {
		dnsServer = map[string]any{
			"tag":    "cf-dns-tcp",
			"type":   "tcp",
			"server": "1.1.1.1",
			"detour": "proton-wg",
		}
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers":  []any{dnsServer},
			"strategy": "ipv4_only",
			"final":    "cf-dns-tcp",
		},
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "socks-in",
				"listen":      "127.0.0.1",
				"listen_port": localSocksPort,
			},
		},
		"endpoints": []any{
			map[string]any{
				"type":        "wireguard",
				"tag":         "proton-wg",
				"mtu":         mtu,
				"address":     []string{"10.2.0.2/32"},
				"private_key": privKeyB64,
				"detour":      "warp-socks",
				"peers": []any{
					map[string]any{
						"address":                       srv.EntryIP,
						"port":                          51820,
						"public_key":                    srv.PublicKey,
						"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
						"persistent_keepalive_interval": 25,
					},
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "warp-socks",
				"server":      "127.0.0.1",
				"server_port": warpSocksPort,
				"version":     "5",
			},
			map[string]any{
				"type": "direct",
				"tag":  "direct",
			},
		},
		"route": map[string]any{
			"final": "proton-wg",
			"rules": []any{
				map[string]any{"action": "sniff"},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func emit(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func emitErr(msg string) {
	emit(map[string]any{"status": "error", "error": msg})
	os.Exit(1)
}

func writeJSONFile(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

func readJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Printf("proton-bridge/%s\nUsage: proton-bridge <version|login|servers|connect|logout>\n", bridgeVersion)
		return
	}
	sub := os.Args[1]
	switch sub {
	case "version":
		fmt.Printf("proton-bridge/%s (srp+stealth)\n", bridgeVersion)
	case "login":
		fs := flag.NewFlagSet("login", flag.ExitOnError)
		stateDir := fs.String("state-dir", ".", "state dir")
		user := fs.String("username", "", "Proton username/email")
		passEnv := fs.String("password-env", "PROTON_PASS", "env var holding password")
		totp := fs.String("totp", "", "optional 2FA code")
		apiProxy := fs.String("api-proxy", "", "optional proxy URL (e.g. socks5://127.0.0.1:10820)")
		_ = fs.Parse(os.Args[2:])
		pass := os.Getenv(*passEnv)
		if *user == "" || pass == "" {
			emitErr("username and password (via --password-env) are required")
		}
		_ = os.MkdirAll(*stateDir, 0700)
		cli, err := newAPIClient(*apiProxy)
		if err != nil {
			emitErr(err.Error())
		}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		sess, err := cli.login(ctx, *user, pass, *totp)
		if err != nil {
			emitErr(err.Error())
		}
		cert, err := cli.requestCert(ctx)
		if err != nil {
			emitErr(err.Error())
		}
		servers, err := cli.fetchServers(ctx, sess.MaxTier)
		if err != nil {
			emitErr(err.Error())
		}
		_ = writeJSONFile(filepath.Join(*stateDir, "session.json"), sess)
		_ = writeJSONFile(filepath.Join(*stateDir, "wg_cert.json"), cert)
		_ = writeJSONFile(filepath.Join(*stateDir, "servers.json"), serverCacheFile{UpdatedAt: time.Now().UTC(), Servers: servers})
		emit(map[string]any{
			"status":          "ok",
			"username":        sess.Username,
			"plan":            sess.PlanName,
			"max_tier":        sess.MaxTier,
			"server_count":    len(servers),
			"cert_expires_at": cert.ExpiresAt.Format(time.RFC3339),
		})
	case "status":
		fs := flag.NewFlagSet("status", flag.ExitOnError)
		stateDir := fs.String("state-dir", ".", "state dir")
		_ = fs.Parse(os.Args[2:])
		var sess protonSession
		var cert wgCertCache
		var sc serverCacheFile
		errS := readJSONFile(filepath.Join(*stateDir, "session.json"), &sess)
		errC := readJSONFile(filepath.Join(*stateDir, "wg_cert.json"), &cert)
		errV := readJSONFile(filepath.Join(*stateDir, "servers.json"), &sc)
		if errS != nil || errC != nil || errV != nil || len(sc.Servers) == 0 {
			emit(map[string]any{
				"status":       "ok",
				"logged_in":    false,
				"server_count": 0,
				"countries":    []string{},
			})
			return
		}
		ccMap := make(map[string]bool)
		var countries []string
		for _, s := range sc.Servers {
			cc := strings.ToUpper(strings.TrimSpace(s.Country))
			if cc != "" && !ccMap[cc] {
				ccMap[cc] = true
				countries = append(countries, cc)
			}
		}
		sort.Strings(countries)
		emit(map[string]any{
			"status":          "ok",
			"logged_in":       true,
			"username":        sess.Username,
			"plan":            sess.PlanName,
			"max_tier":        sess.MaxTier,
			"server_count":    len(sc.Servers),
			"cert_expires_at": cert.ExpiresAt.Format(time.RFC3339),
			"countries":       countries,
		})
	case "servers":
		fs := flag.NewFlagSet("servers", flag.ExitOnError)
		stateDir := fs.String("state-dir", ".", "state dir")
		country := fs.String("country", "", "optional country filter")
		_ = fs.Parse(os.Args[2:])
		var sc serverCacheFile
		if err := readJSONFile(filepath.Join(*stateDir, "servers.json"), &sc); err != nil {
			emitErr("not logged in or no cached servers: " + err.Error())
		}
		var list []cachedServer
		cFilter := strings.ToUpper(strings.TrimSpace(*country))
		for _, s := range sc.Servers {
			if cFilter != "" && cFilter != "AUTO" && !strings.EqualFold(s.Country, cFilter) {
				continue
			}
			list = append(list, s)
		}
		emit(map[string]any{"status": "ok", "count": len(list), "servers": list})
	case "connect":
		fs := flag.NewFlagSet("connect", flag.ExitOnError)
		stateDir := fs.String("state-dir", ".", "state dir")
		cfgOut := fs.String("singbox-config", "", "path to write sing-box WireGuard JSON")
		socksPort := fs.Int("socks-port", 10820, "local SOCKS5 port")
		country := fs.String("country", "AUTO", "country code or AUTO")
		serverName := fs.String("server", "", "specific server name (e.g. NL-FREE#1)")
		mode := fs.String("mode", "warp-wg", "warp-wg, stealth, or wireguard")
		warpSocksPort := fs.Int("warp-socks-port", 10850, "local WARP MASQUE SOCKS5 port for warp-wg mode")
		sbSchema := fs.String("singbox-schema", "v14", "sing-box DNS schema: v14 (desktop) or v11 (android)")
		sni := fs.String("sni", "", "optional TLS SNI for stealth")
		dialProxy := fs.String("dial-proxy", "", "optional SOCKS5 upstream proxy for chaining")
		_ = fs.Parse(os.Args[2:])
		if *cfgOut == "" {
			emitErr("--singbox-config is required")
		}
		var cert wgCertCache
		if err := readJSONFile(filepath.Join(*stateDir, "wg_cert.json"), &cert); err != nil {
			emitErr("no WireGuard cert cached — login first: " + err.Error())
		}
		var sc serverCacheFile
		if err := readJSONFile(filepath.Join(*stateDir, "servers.json"), &sc); err != nil || len(sc.Servers) == 0 {
			emitErr("no servers cached — login first")
		}
		var candidates []cachedServer
		wantSrv := strings.TrimSpace(*serverName)
		wantCC := strings.ToUpper(strings.TrimSpace(*country))
		for _, s := range sc.Servers {
			if wantSrv != "" {
				if strings.EqualFold(s.Name, wantSrv) {
					candidates = append(candidates, s)
					break
				}
				continue
			}
			if wantCC == "" || wantCC == "AUTO" || strings.EqualFold(s.Country, wantCC) {
				candidates = append(candidates, s)
				if len(candidates) >= 25 {
					break
				}
			}
		}
		if len(candidates) == 0 {
			candidates = append(candidates, sc.Servers[0])
		}
		m := strings.ToLower(strings.TrimSpace(*mode))
		if m == "warp-wg" || m == "warp" {
			picked := &candidates[0]
			raw, err := buildSingBoxWarpWGConfig(*picked, cert.PrivateKeyBase64, *warpSocksPort, *socksPort, 1180, *sbSchema)
			if err != nil {
				emitErr(err.Error())
			}
			if err := os.WriteFile(*cfgOut, raw, 0600); err != nil {
				emitErr(err.Error())
			}
			emit(map[string]any{
				"status":    "ready",
				"transport": "warp-wg",
				"server":    picked.Name,
				"country":   picked.Country,
				"city":      picked.City,
				"entry_ip":  picked.EntryIP,
			})
			return
		}
		if m == "wireguard" || m == "direct" {
			picked := &candidates[0]
			raw, err := buildSingBoxWireGuardConfig(*picked, cert.PrivateKeyBase64, picked.EntryIP, 51820, *socksPort, 1320)
			if err != nil {
				emitErr(err.Error())
			}
			if err := os.WriteFile(*cfgOut, raw, 0600); err != nil {
				emitErr(err.Error())
			}
			emit(map[string]any{
				"status":    "ready",
				"transport": "wireguard",
				"server":    picked.Name,
				"country":   picked.Country,
				"city":      picked.City,
				"entry_ip":  picked.EntryIP,
			})
			return
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		type raceRes struct {
			srv       cachedServer
			localPort int
			errCh     <-chan error
			cancel    context.CancelFunc
			err       error
		}
		resCh := make(chan raceRes, len(candidates))
		for _, cand := range candidates {
			c := cand
			cCtx, cCancel := context.WithCancel(ctx)
			go func() {
				lp, ech, err := runStealthBridge(cCtx, c.StealthIP, c.StealthPort, *sni, *dialProxy)
				if err != nil {
					cCancel()
				}
				resCh <- raceRes{srv: c, localPort: lp, errCh: ech, cancel: cCancel, err: err}
			}()
		}
		var picked *cachedServer
		var localPort int
		var errCh <-chan error
		var winCancel context.CancelFunc
		var lastErr error
		remaining := len(candidates)
		for i := 0; i < len(candidates); i++ {
			r := <-resCh
			remaining--
			if r.err == nil && picked == nil {
				sCopy := r.srv
				picked = &sCopy
				localPort = r.localPort
				errCh = r.errCh
				winCancel = r.cancel
				break
			}
			if r.cancel != nil {
				r.cancel()
			}
			if r.err != nil {
				lastErr = r.err
			}
		}
		if remaining > 0 {
			go func(rem int) {
				for j := 0; j < rem; j++ {
					r := <-resCh
					if r.cancel != nil {
						r.cancel()
					}
				}
			}(remaining)
		}
		if picked == nil {
			emitErr(fmt.Sprintf("all %d stealth candidates failed: %v", len(candidates), lastErr))
		}
		defer winCancel()
		raw, err := buildSingBoxWireGuardConfig(*picked, cert.PrivateKeyBase64, "127.0.0.1", localPort, *socksPort, 1320)
		if err != nil {
			emitErr(err.Error())
		}
		if err := os.WriteFile(*cfgOut, raw, 0600); err != nil {
			emitErr(err.Error())
		}
		emit(map[string]any{
			"status":       "ready",
			"transport":    "stealth",
			"server":       picked.Name,
			"country":      picked.Country,
			"city":         picked.City,
			"entry_ip":     picked.StealthIP,
			"stealth_port": picked.StealthPort,
			"local_udp":    localPort,
		})
		select {
		case <-ctx.Done():
		case <-errCh:
		}
	case "logout":
		fs := flag.NewFlagSet("logout", flag.ExitOnError)
		stateDir := fs.String("state-dir", ".", "state dir")
		_ = fs.Parse(os.Args[2:])
		_ = os.Remove(filepath.Join(*stateDir, "session.json"))
		_ = os.Remove(filepath.Join(*stateDir, "wg_cert.json"))
		_ = os.Remove(filepath.Join(*stateDir, "servers.json"))
		emit(map[string]any{"status": "ok"})
	default:
		emitErr("unknown command: " + sub)
	}
}