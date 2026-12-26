package flowtls

// 同端口真实 HTTP/3 (QUIC) 伪装站：
// 接收 *fttsubasa.Server.MasqueradePacketConn() 分流出的未认证 UDP 探测报文，
// 复用同一份真证书（ALPN: h3）与 flowtls.MasqueradeHTTPHandler 响应真实 HTTP/3 请求，
// 使同端口在 TCP (HTTPS) 与 UDP (HTTP/3) 上对外展现完全一致的真实 nginx 站点。

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	log "github.com/sirupsen/logrus"

	ft "github.com/luowei729/flowtls"
)

type h3Masquerade struct {
	quicLn *quic.Listener
	server *http3.Server
}

func startH3Masquerade(pconn net.PacketConn, certFile, keyFile, tag string) (*h3Masquerade, error) {
	if pconn == nil || certFile == "" || keyFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3): 加载 HTTP/3 伪装站证书失败: %w", err)
	}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h3"},
	}
	qLn, err := quic.Listen(pconn, tlsCfg, &quic.Config{
		MaxIncomingStreams: 64,
	})
	if err != nil {
		return nil, fmt.Errorf("flowtls(h3): 启动 HTTP/3 伪装站监听失败: %w", err)
	}
	h3Srv := &http3.Server{
		Handler: ft.MasqueradeHTTPHandler(""),
	}
	m := &h3Masquerade{
		quicLn: qLn,
		server: h3Srv,
	}
	go func() {
		if serr := h3Srv.ServeListener(qLn); serr != nil {
			log.WithField("tag", tag).Debugf("flowtls(h3): HTTP/3 伪装站退出: %v", serr)
		}
	}()
	log.WithField("tag", tag).Infof("flowtls HTTP/3 伪装网站已启动 %s (QUIC v1, ALPN h3)", pconn.LocalAddr())
	return m, nil
}

func (m *h3Masquerade) Close() {
	if m == nil {
		return
	}
	if m.server != nil {
		_ = m.server.Close()
	}
	if m.quicLn != nil {
		_ = m.quicLn.Close()
	}
}
