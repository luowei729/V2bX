package flowtls

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/common/format"
	"github.com/InazumaV/V2bX/common/rate"
	"github.com/InazumaV/V2bX/limiter"
	"github.com/juju/ratelimit"

	ft "github.com/luowei729/flowtls"
	quicgo "github.com/sagernet/quic-go"
	log "github.com/sirupsen/logrus"
)

// udpMaxSessions 是每条连接上同时存在的 UDP 会话上限。
//
// 每个会话在服务端占一个出站 UDP socket，而 Linux 临时端口只有约 28k 个。
// 上限只拦新建，不驱逐已有会话（驱逐正在传数据的会话会无故丢流）。
const udpMaxSessions = 256

// acceptLoop 不断接受新的 QUIC 连接。
//
// 一条 QUIC 连接 = 一个客户端（一个伪 TCP 四元组），
// 里面同时跑 TCP 流与 UDP DATAGRAM，两条通路必须并行：
// 串行会让 UDP 堵住 TCP（反之亦然）。
func (n *node) acceptLoop() {
	defer n.wg.Done()
	for {
		conn, err := n.server.Accept(n.ctx)
		if err != nil {
			if n.ctx.Err() != nil || isClosedErr(err) {
				return
			}
			log.WithFields(log.Fields{"tag": n.tag}).Debug("flowtls: accept: ", err)
			continue
		}
		// 凭据即用户标识（v2board 把 uuid 当密码下发）。
		user := n.server.CredentialOf(conn)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.serveConn(conn, user)
		}()
	}
}

// isClosedErr 判断错误是否只是「服务端正在关闭」这类正常结束。
//
// 不区分的话，每次重启节点都会在日志里刷一片 ERROR，真正的故障会被淹没。
func isClosedErr(err error) bool {
	if err == nil {
		return true
	}
	msg := err.Error()
	return contains(msg, "closed") || contains(msg, "EOF")
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// serveConn 在一条连接上同时处理 TCP 流与 UDP 数据报。
func (n *node) serveConn(conn *quicgo.Conn, user string) {
	defer func() { _ = conn.CloseWithError(0, "") }()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n.serveStreams(conn, user)
	}()
	go func() {
		defer wg.Done()
		n.serveDatagrams(conn, user)
	}()
	wg.Wait()
}

// serveStreams 接受流并逐条转发。
func (n *node) serveStreams(conn *quicgo.Conn, user string) {
	for {
		stream, err := conn.AcceptStream(n.ctx)
		if err != nil {
			return
		}
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.handleStream(conn, stream, user)
		}()
	}
}

// handleStream 解析目标地址帧，然后拨号并双向转发。
//
// 流首帧是 `[len u16][ATYP][ADDR][PORT]`，**必须由本层读掉**：
// 这与 vless/trojan 不同（那里目标地址在协议握手头里）。
func (n *node) handleStream(conn *quicgo.Conn, stream *quicgo.Stream, user string) {
	// 首帧正常只有几十字节，给 8 秒上限：连地址帧都读不出来，
	// 说明对端不是本协议或链路已断。
	_ = stream.SetReadDeadline(time.Now().Add(8 * time.Second))
	host, port, err := readAddressFrame(stream)
	_ = stream.SetReadDeadline(time.Time{})
	if err != nil {
		// **只关这条流，绝不关整条连接**：一条连接上有几十条并发流
		// （浏览器并发请求），关连接会一起杀掉。
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}

	ip := peerIP(conn)
	if _, reject := n.checkLimit(user, ip, true); reject {
		log.WithFields(log.Fields{"tag": n.tag, "user": user}).
			Warn("flowtls: 用户超限，拒绝连接")
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dst, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		log.WithFields(log.Fields{"tag": n.tag, "target": target}).
			Debug("flowtls: 拨号失败: ", err)
		stream.CancelRead(0)
		_ = stream.Close()
		return
	}
	defer dst.Close()

	if bucket, _ := n.checkLimit(user, ip, true); bucket != nil {
		dst = rate.NewConnRateLimiter(dst, bucket)
	}

	n.pipeStream(stream, dst, user)
}

// pipeStream 做双向拷贝并统计流量。
//
// 上下行都要算：面板按 u+d 计费，漏掉任何一个方向都会少算一半。
func (n *node) pipeStream(stream *quicgo.Stream, dst net.Conn, user string) {
	storage := n.counter.GetCounter(user)
	var wg sync.WaitGroup
	wg.Add(2)
	// 客户端 → 目标（上行）
	go func() {
		defer wg.Done()
		written, _ := io.Copy(dst, stream)
		storage.UpCounter.Add(written)
		// 上行结束要关掉目标的写方向，让对端看到 EOF；
		// 直接 Close 会把还可能到达的下行数据一起切断。
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		stream.CancelRead(0)
	}()
	// 目标 → 客户端（下行）
	go func() {
		defer wg.Done()
		written, _ := io.Copy(stream, dst)
		storage.DownCounter.Add(written)
		_ = stream.Close()
	}()
	wg.Wait()
}

// readAddressFrame 从流里读一帧目标地址。
//
// 与 sing-box 适配层的 readAddressFrame 完全一致（格式由
// flowtls.EncodeTarget 定义），两边任何一处走样都会让客户端连不上。
func readAddressFrame(reader io.Reader) (string, uint16, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(reader, lenBuf[:]); err != nil {
		return "", 0, err
	}
	frameLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if frameLen == 0 || frameLen > 300 {
		return "", 0, errors.New("flowtls: invalid address frame length")
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(reader, frame); err != nil {
		return "", 0, err
	}
	return ft.DecodeAddressFrame(frame)
}

// udpSession 是一条 UDP 会话（一个 session 号对应一个出站 socket）。
type udpSession struct {
	conn   *net.UDPConn
	cancel context.CancelFunc
}

// serveDatagrams 接收 UDP 数据报并按 session 分发。
//
// quic-go 的 ReceiveDatagram 是**单消费者**语义，所以这里只有一个循环，
// 收到后自己按 session 号分发。
func (n *node) serveDatagrams(conn *quicgo.Conn, user string) {
	var (
		mu       sync.Mutex
		sessions = make(map[uint32]*udpSession)
	)
	defer func() {
		mu.Lock()
		list := make([]*udpSession, 0, len(sessions))
		for _, s := range sessions {
			list = append(list, s)
		}
		sessions = make(map[uint32]*udpSession)
		mu.Unlock()
		for _, s := range list {
			s.cancel()
			_ = s.conn.Close()
		}
	}()

	for {
		data, err := conn.ReceiveDatagram(n.ctx)
		if err != nil {
			return
		}
		id, targetFrame, payload, ok := ft.ParseClientDatagram(data)
		if !ok {
			continue
		}
		host, port, derr := ft.DecodeAddressFrame(targetFrame)
		if derr != nil {
			continue
		}
		if _, reject := n.checkLimit(user, peerIP(conn), false); reject {
			continue
		}

		mu.Lock()
		sess, exists := sessions[id]
		if !exists {
			if len(sessions) >= udpMaxSessions {
				mu.Unlock()
				continue
			}
			raddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if rerr != nil {
				mu.Unlock()
				continue
			}
			// 用 DialUDP 而不是 ListenUDP：只有已连接的 socket 才能保证
			// 「只收这个对端的包」，否则任意来源都能往会话里灌数据。
			c, cerr := net.DialUDP("udp", nil, raddr)
			if cerr != nil {
				mu.Unlock()
				continue
			}
			ctx, cancel := context.WithCancel(n.ctx)
			sess = &udpSession{conn: c, cancel: cancel}
			sessions[id] = sess
			n.wg.Add(1)
			go n.udpReturn(ctx, conn, c, id, user, func() {
				mu.Lock()
				delete(sessions, id)
				mu.Unlock()
			})
		}
		mu.Unlock()
		if _, werr := sess.conn.Write(payload); werr != nil {
			log.WithFields(log.Fields{"tag": n.tag}).Debug("flowtls: UDP 发送失败: ", werr)
		}
	}
}

// udpReturn 把目标的回包写回 QUIC DATAGRAM。
//
// 空闲回收靠读超时：UDP 是无连接的，没有 FIN 可以等。
func (n *node) udpReturn(ctx context.Context, conn *quicgo.Conn, c *net.UDPConn,
	id uint32, user string, onDestroy func()) {
	defer n.wg.Done()
	defer onDestroy()
	storage := n.counter.GetCounter(user)
	buf := make([]byte, 65535)
	var out []byte
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = c.SetReadDeadline(time.Now().Add(n.udpTimeout))
		nn, err := c.Read(buf)
		if err != nil {
			return // 超时或关闭
		}
		out = ft.EncodeServerDatagram(out, id, buf[:nn])
		if err := conn.SendDatagram(out); err != nil {
			return
		}
		storage.DownCounter.Add(int64(nn))
	}
}

// peerIP 取对端 IP 文本（限速与在线统计要用）。
func peerIP(conn *quicgo.Conn) string {
	if addr, ok := conn.RemoteAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	ap, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return ""
	}
	return ap.Addr().String()
}

// checkLimit 做用户级的连接数/设备数/速率检查。
//
// 返回的 bucket 非 nil 时调用方必须用它限速（与其它 core 一致）。
// reject=true 表示应当直接拒绝这条连接。
func (n *node) checkLimit(user, ip string, isTCP bool) (*ratelimit.Bucket, bool) {
	l, err := limiter.GetLimiter(n.tag)
	if err != nil {
		// 限速器还没建好（节点刚启动）时放行：拒绝会让所有流量在
		// 面板同步完成前的几秒内全断，比「短暂不限速」糟得多。
		return nil, false
	}
	b, r := l.CheckLimit(format.UserTag(n.tag, user), ip, isTCP, true)
	if b == nil {
		return nil, r
	}
	return b, r
}

// logrusLogger 把 V2bX 的 logrus 适配成 flowtls 的 Logger 接口。
//
// flowtls 的签名是 Debug/Info/Warn/Error(args ...any)，直接交给 logrus
// 的同名方法即可 —— 两者语义一致，级别过滤由 V2bX 的 Log.Level 决定。
type logrusLogger struct{ tag string }

func (l *logrusLogger) entry() *log.Entry {
	return log.WithField("tag", l.tag)
}

func (l *logrusLogger) Debug(args ...any) { l.entry().Debug(args...) }
func (l *logrusLogger) Info(args ...any)  { l.entry().Info(args...) }
func (l *logrusLogger) Warn(args ...any)  { l.entry().Warn(args...) }
func (l *logrusLogger) Error(args ...any) { l.entry().Error(args...) }
