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
		// **连接级日志**：没有这几行，面板开 debug 也只能看到
		// 「防火墙规则」与「节点已启动」，无法判断「到底有没有客户端连上来」。
		//
		// 粒度与其它 core 对齐（hysteria2 打 `inbound connection from/to`）：
		// 一条 flowtls 连接就是一个客户端会话，不像流那样几十条。
		// 用 Info 而不是 Debug：`Log.Level=error` 是生产默认值，
		// 用户排查「连不上」时最先要的就是这行。
		log.WithFields(log.Fields{
			"tag":  n.tag,
			"user": user,
			"peer": conn.RemoteAddr().String(),
		}).Info("flowtls: 新连接")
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
	start := time.Now()
	// 连接结束时记时长：这是「客户端是否稳定」最直接的指标。
	// 频繁的秒级断开通常意味着 IM 层握手失败，而不是空闲回收。
	defer func() {
		log.WithFields(log.Fields{
			"tag":     n.tag,
			"user":    user,
			"peer":    conn.RemoteAddr().String(),
			"elapsed": time.Since(start).Round(time.Second).String(),
		}).Info("flowtls: 连接结束")
	}()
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

	// 目标地址用 **Info**：与同一台机器上 hysteria2 节点的
	// `inbound connection to <target>` 完全对齐（vb 的 sing core 由
	// sing-box 自己打这行，级别就是 Info）。
	//
	// 用 Info 而不是 Debug 的理由：用户排查「某个站点打不开」时，
	// 最先要确认的就是「目标地址有没有解析对、有没有真的去连」。
	// 放在 Debug 里意味着排查第一步就得改配置重启，而重启本身会让
	// 现场消失（连接是断的，重启后重新握手，问题可能不再复现）。
	log.WithFields(log.Fields{
		"tag":  n.tag,
		"user": user,
	}).Info("inbound connection to ", target)

	if bucket, _ := n.checkLimit(user, ip, true); bucket != nil {
		dst = rate.NewConnRateLimiter(dst, bucket)
	}

	n.proxyStream(stream, dst, user)
}

// flowStream 是 proxyStream / pipeStream 需要的最小流接口。
//
// 抽成接口而不是直接用 *quicgo.Stream：后者是具体类型，单测无法构造，
// 于是「节点关闭能不能打断转发」这件事就永远测不到——而这正是
// 2026-12-10 那次「面板改配置后节点消失」事故的关键路径。
// *quicgo.Stream 满足这个接口，调用方无需改动。
type flowStream interface {
	io.Reader
	io.Writer
	Close() error
	CancelRead(quicgo.StreamErrorCode)
}

// watchDstOnNodeClose 把目标连接的生命周期挂到节点 ctx 上。
//
// 返回的 stop 必须在调用方返回前执行（defer），否则协程会泄漏。
//
// 为什么必须有它：单靠关 QUIC 流打断不了下行拷贝。
//   - 「上行」协程 io.Copy(dst, stream) 会因流关闭而返回，
//     但它随后调的是 dst.CloseWrite()——只关**写**方向；
//   - 「下行」协程 io.Copy(stream, dst) 阻塞在 dst.Read() 上，
//     而 CloseWrite 不影响读。目标若是 keep-alive 长连接
//     （Google / Cloudflare 的 443），它既不再发数据也不会关，
//     这次读就永远不返回。
//
// 后果链（2026-12-10 真机事故）：handleStream 不返回 →
// node.close() 里的 wg.Wait() 永久阻塞 → DelNode 不返回 →
// AddNode 不执行 → 面板改一次带宽，节点就从这台机器上彻底消失
// （端口不再监听，而进程、日志都看起来正常，全站断线 14 分钟）。
func watchDstOnNodeClose(ctx context.Context, dst io.Closer) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = dst.Close()
		case <-done:
		}
	}()
	return func() { close(done) }
}

// proxyStream 转发一条流，并把目标连接的生命周期绑到节点上。
//
// 单测直接调用它（见 node_test.go 的 TestProxyStreamUnblocksOnNodeClose）。
func (n *node) proxyStream(stream flowStream, dst net.Conn, user string) {
	stop := watchDstOnNodeClose(n.ctx, dst)
	defer stop()
	n.pipeStream(stream, dst, user)
}

// pipeStream 做双向拷贝并统计流量。
//
// 上下行都要算：面板按 u+d 计费，漏掉任何一个方向都会少算一半。
func (n *node) pipeStream(stream flowStream, dst net.Conn, user string) {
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
			// 新建 UDP 会话时记一行（Debug）：这是「UDP 到底通不通」的唯一线索。
			// 只在建会话时打，同一会话的后续包不打 —— DNS 一次查询就是
			// 一个会话，但游戏/QUIC 流量会复用同一个会话几千个包。
			log.WithFields(log.Fields{
				"tag":    n.tag,
				"user":   user,
				"target": raddr.String(),
				"sid":    id,
			}).Debug("flowtls: UDP 会话建立")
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
