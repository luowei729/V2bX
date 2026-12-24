package flowtls

import (
	"context"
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
	fttsubasa "github.com/luowei729/flowtls/tsubasa"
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

// serveConn 在一条 tsubasa 连接上同时处理 TCP 流与 UDP 数据报。
func (n *node) serveConn(conn *fttsubasa.Conn, user string) {
	defer func() { _ = conn.Close() }()
	start := time.Now()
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
func (n *node) serveStreams(conn *fttsubasa.Conn, user string) {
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

// handleStream 直接从 tsubasa 流元数据读取目标地址，拨号并双向转发。
// tsubasa 流在 Open(addr) 时已携带目标地址，无需再读首帧地址。
func (n *node) handleStream(conn *fttsubasa.Conn, stream *fttsubasa.StreamConn, user string) {
	target := stream.Addr()
	if target == "" {
		_ = stream.Close()
		return
	}

	ip := peerIP(conn)
	// 只检查一次并复用返回的限速 bucket：避免同一条流重复触发 checkLimit。
	bucket, reject := n.checkLimit(user, ip, true)
	if reject {
		log.WithFields(log.Fields{"tag": n.tag, "user": user}).
			Warn("flowtls: 用户超限，拒绝连接")
		_ = stream.Close()
		return
	}

	dst, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		log.WithFields(log.Fields{"tag": n.tag, "target": target}).
			Debug("flowtls: 拨号失败: ", err)
		_ = stream.Close()
		return
	}
	defer dst.Close()

	log.WithFields(log.Fields{
		"tag":  n.tag,
		"user": user,
	}).Info("inbound connection to ", target)

	if bucket != nil {
		dst = rate.NewConnRateLimiter(dst, bucket)
	}

	// 同时监听节点上下文与单条连接上下文：
	// 无论是面板重载关节点，还是单个客户端异常掉线，都能立刻打断阻塞在 dst.Read() 上的下行转发。
	streamCtx, cancelStream := context.WithCancel(n.ctx)
	defer cancelStream()
	stopConnWatch := context.AfterFunc(conn.Context(), cancelStream)
	defer stopConnWatch()

	n.proxyStreamContext(streamCtx, stream, dst, user)
}

// flowStream 是 proxyStream / pipeStream 需要的最小流接口。
// *fttsubasa.StreamConn 满足这个接口，单测也可用 fakeStream 覆盖节点关闭路径。
type flowStream interface {
	io.Reader
	io.Writer
	Close() error
	CloseRead() error
}

// watchDstOnNodeClose 把目标连接与流的生命周期挂到 ctx（节点或连接）上。
//
// 返回的 stop 必须在调用方返回前执行（defer），否则协程会泄漏。
func watchDstOnNodeClose(ctx context.Context, dst io.Closer, stream flowStream) (stop func()) {
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = dst.Close()
			if stream != nil {
				_ = stream.CloseRead()
				_ = stream.Close()
			}
		case <-done:
		}
	}()
	return func() { close(done) }
}

// proxyStream 转发一条流，并把目标连接的生命周期绑到节点上。
//
// 单测直接调用它（见 node_test.go 的 TestProxyStreamUnblocksOnNodeClose）。
func (n *node) proxyStream(stream flowStream, dst net.Conn, user string) {
	n.proxyStreamContext(n.ctx, stream, dst, user)
}

// proxyStreamContext 转发一条流，并监听指定 ctx（节点关闭或单条连接断开）。
func (n *node) proxyStreamContext(ctx context.Context, stream flowStream, dst net.Conn, user string) {
	stop := watchDstOnNodeClose(ctx, dst, stream)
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
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		_ = stream.CloseRead()
	}()
	// 目标 → 客户端（下行）
	go func() {
		defer wg.Done()
		written, _ := io.Copy(stream, dst)
		storage.DownCounter.Add(written)
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = stream.Close()
		}
	}()
	wg.Wait()
}

// udpSession 是一条 UDP 会话（一个 session 号对应一个出站 socket）。
type udpSession struct {
	conn   *net.UDPConn
	cancel context.CancelFunc
}

// serveDatagrams 接收 UDP 数据报并按 session 分发。
func (n *node) serveDatagrams(conn *fttsubasa.Conn, user string) {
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

	storage := n.counter.GetCounter(user)

	defrag := ft.NewUDPDefragger()
	for {
		data, err := conn.ReceiveDatagram(n.ctx)
		if err != nil {
			return
		}
		id, targetFrame, payload, ready := defrag.Feed(data)
		if !ready {
			continue
		}
		host, port, derr := ft.DecodeAddressFrame(targetFrame)
		if derr != nil {
			continue
		}
		if _, reject := n.checkLimit(user, peerIP(conn), false); reject {
			continue
		}
		// 每次按本包目标地址解析，支持单会话向不同目标发包（FullCone / 透明代理）。
		raddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if rerr != nil {
			continue
		}

		mu.Lock()
		sess, exists := sessions[id]
		if !exists {
			if len(sessions) >= udpMaxSessions {
				mu.Unlock()
				continue
			}
			// 先解锁再创建出站 socket，避免阻塞锁死整条连接的 UDP 回收与分发。
			mu.Unlock()
			// 使用未连接双栈 UDP socket（回落 udp4）：允许同一会话向多目标发包，
			// 并接收任意远端发来的 FullCone 回包，把真实源地址透传回客户端。
			c, cerr := net.ListenUDP("udp", nil)
			if cerr != nil {
				c, cerr = net.ListenUDP("udp4", nil)
				if cerr != nil {
					continue
				}
			}

			mu.Lock()
			if existing, dup := sessions[id]; dup {
				// 并发已建立同名会话：关闭多余 socket 并复用已有会话。
				sess = existing
				mu.Unlock()
				_ = c.Close()
			} else if len(sessions) >= udpMaxSessions {
				mu.Unlock()
				_ = c.Close()
				continue
			} else {
				// 新建 UDP 会话时记一行（Debug）：这是「UDP 到底通不通」的唯一线索。
				log.WithFields(log.Fields{
					"tag":    n.tag,
					"user":   user,
					"target": raddr.String(),
					"sid":    id,
				}).Debug("flowtls: UDP 会话建立")
				ctx, cancel := context.WithCancel(n.ctx)
				created := &udpSession{conn: c, cancel: cancel}
				sess = created
				sessions[id] = created
				n.wg.Add(1)
				go n.udpReturn(ctx, conn, c, id, user, func() {
					mu.Lock()
					// 仅当表项仍是本会话时删除，避免旧会话延迟收尾误删同名新会话。
					if sessions[id] == created {
						delete(sessions, id)
					}
					mu.Unlock()
				})
				mu.Unlock()
			}
		} else {
			mu.Unlock()
		}
		if wn, werr := sess.conn.WriteToUDP(payload, raddr); werr != nil {
			log.WithFields(log.Fields{"tag": n.tag}).Debug("flowtls: UDP 发送失败: ", werr)
		} else if wn > 0 {
			// 上行 UDP 流量计入用户上行统计，避免 UDP 上行漏计费。
			storage.UpCounter.Add(int64(wn))
		}
	}
}

// udpReturn 把任意目标的回包（携带真实远端源地址）经透明分片写回 tsubasa 数据报流。
//
// 空闲回收靠读超时：UDP 是无连接的，没有 FIN 可以等。
func (n *node) udpReturn(ctx context.Context, conn *fttsubasa.Conn, c *net.UDPConn,
	id uint32, user string, onDestroy func()) {
	defer n.wg.Done()
	// 必须关闭出站 UDP socket：避免正常 120s 空闲超时退出时 fd 与临时端口永久泄漏。
	defer c.Close()
	defer onDestroy()
	storage := n.counter.GetCounter(user)
	buf := make([]byte, 65535)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_ = c.SetReadDeadline(time.Now().Add(n.udpTimeout))
		nn, src, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // 超时或关闭
		}
		srcFrame, ferr := ft.EncodeAddressFrame(netip.AddrPortFrom(src.Addr().Unmap(), src.Port()))
		if ferr != nil {
			continue
		}
		if err := conn.SendUDP(id, srcFrame, buf[:nn]); err != nil {
			// 仅超最大分片上限时按 UDP 语义静默丢弃，不杀死健康会话；底层连接关闭则立即退出。
			if errors.Is(err, fttsubasa.ErrDatagramTooLarge) {
				continue
			}
			return
		}
		storage.DownCounter.Add(int64(nn))
	}
}

// peerIP 取对端 IP 文本（限速与在线统计要用）。
func peerIP(conn *fttsubasa.Conn) string {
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
