package flowtls

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/common/counter"
	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
	log "github.com/sirupsen/logrus"

	ft "github.com/luowei729/flowtls"
	fttsubasa "github.com/luowei729/flowtls/tsubasa"
)

// nodeCloseTimeout 是 close() 等待所有协程退出的上限。
//
// 取值依据：正常关闭时 acceptLoop 与各连接协程都是「ctx 取消 → 立刻返回」，
// 实测在毫秒级完成；唯一需要等的是 udpReturn 的读超时（默认 120 秒，
// 但它的 socket 也会被 Close，所以同样立刻返回）。
// 给 10 秒足够覆盖任何正常情况，同时不会让面板的一次配置变更卡住太久。
//
// 声明成变量而不是常量：单测要把它调小，否则一条用例要跑 10 秒。
var nodeCloseTimeout = 10 * time.Second

// node 是一个 FlowTLS 节点（= 一个监听端口 + 一组凭据）。
type node struct {
	tag    string
	server *fttsubasa.Server

	// masq 是同端口的真证书网站（抗主动端口探测）。
	//
	// 与 sing-box 适配层共用库里的同一份实现（flowtls/masquerade.go），
	// 所以两边看到的响应头、状态码、超时完全一致——
	// 关掉时不需要重启也能被探测到不同，所以不能只在一侧实现。
	//
	// 没有证书时保持 nil（只跑隧道），有证书且有站点就 Serve。
	masq   *ft.Masquerade
	h3Masq *h3Masquerade

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// counter 记录每个用户（uuid）的上下行字节数。
	//
	// 用 V2bX 自带的 TrafficCounter 而不是自造 map：面板任务通过
	// GetUserTrafficSlice(tag, true) 取值并清零，语义必须与其它 core 一致，
	// 否则会出现「流量重复上报」或「上报后不清零」这类计费事故。
	counter   *counter.TrafficCounter
	reportMin int64
	// udpTimeout 是 UDP 会话空闲回收时间（与 sing-box 适配层默认一致）。
	udpTimeout time.Duration

	// mu 保护 uidMap。
	//
	// 面板的用户同步任务并发地 AddUsers/DelUsers，而流量上报协程在
	// GetUserTrafficSlice 里读 —— 与 core/sing 的 UserMap 同一取舍。
	mu     sync.RWMutex
	uidMap map[string]int
}

func (n *node) uidOf(uuid string) int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return n.uidMap[uuid]
}

func (n *node) setUser(uuid string, uid int) {
	n.mu.Lock()
	n.uidMap[uuid] = uid
	n.mu.Unlock()
}

func (n *node) delUser(uuid string) {
	n.mu.Lock()
	delete(n.uidMap, uuid)
	n.mu.Unlock()
}

// AddNode 建立节点监听。
//
// 用 core 级配置里的 ListenIP（与其它协议一致）：V2bX 的部署习惯是
// 一个 conf.Options 里写一次 ListenIP，所有节点共用。
func (f *Flowtls) AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error {
	if info.Flowtls == nil {
		return fmt.Errorf("flowtls: 节点 %s 缺少 flowtls 参数", tag)
	}
	listenIP := config.ListenIP
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	addr, err := netip.ParseAddr(listenIP)
	if err != nil {
		return fmt.Errorf("flowtls: ListenIP 不合法: %s", err)
	}
	addr = addr.Unmap()
	port := uint16(info.Common.ServerPort)
	if port == 0 {
		return fmt.Errorf("flowtls: 节点 %s 的 server_port 为 0", tag)
	}

	ctx, cancel := context.WithCancel(context.Background())
	n := &node{
		tag:        tag,
		ctx:        ctx,
		cancel:     cancel,
		counter:    counter.NewTrafficCounter(),
		reportMin:  config.ReportMinTraffic * 1024,
		udpTimeout: 120 * time.Second,
		uidMap:     make(map[string]int),
	}

	// tsubasa 内层不再使用 QUIC/TLS（外层 AES-128-GCM 已完成逐包加密与鉴权），
	// 同端口真证书仍由下方的 startMasquerade 独立用于抗主动端口探测。
	srv, err := fttsubasa.NewServer(fttsubasa.ServerOptions{
		FlowTLS: ft.ServerConfig{
			Listen:    netip.AddrPortFrom(addr, port),
			Handshake: ft.HandshakeSymbolic,
			// 凭据由面板下发：允许零用户启动，随后 AddUsers 逐个加。
			DynamicUsers: true,
			// ISNMark=0 表示两端各自从 password 派生，部署间自动不同。
			ISNMark: info.Flowtls.ISNMark,
			// 传输层日志直接进 V2bX 的 logrus：受 Log.Level 控制。
			Logger: &logrusLogger{tag: tag},
		},
		// up_mbps 作为可选发送速率上限；0 表示交由 cc.Estimator 自动探测。
		SendBPS: mbpsToBPS(info.Flowtls.UpMbps),
		// OnStats 每 2 秒回调一次 tsubasa 路径统计，字段与 sing-box 适配层逐字对齐。
		OnStats: func(s fttsubasa.PathStats) {
			log.WithField("tag", tag).Debugf(
				"flowtls: tsubasa 路径统计 peer=%s rtt=%v min_rtt=%v btlbw=%d inflight=%d "+
					"sent=%d lost=%d loss_pct=%d repairs=%d rebuilt=%d conns=%d mode=%s knee=%d",
				s.Remote, s.RTT.Round(time.Millisecond), s.SmoothedRTT.Round(time.Millisecond),
				s.BtlBw, s.InFlight, s.SentPackets, s.LostPackets,
				s.LossPct, s.RepairsSent, s.Rebuilt, s.Conns, s.Mode, s.Knee)
		},
	})
	if err != nil {
		cancel()
		return err
	}
	n.server = srv

	// 隧道先跑起来（acceptLoop 不依赖下面的节点注册，尽早启动能减少
	// 「客户端已能握手、服务端还没在收」的窗口）。
	n.wg.Add(1)
	go n.acceptLoop()

	// 同端口真证书网站（方案 B 必选）：内核原生完成三次握手，首条 ClientHello
	// 经 n.server.TakeoverClientHello 校验 HMAC 命中后静默移交 FlowTLS，未命中则展示伪装站。
	if err := n.startMasquerade(listenIP, port, config.CertConfig); err != nil {
		n.close()
		return err
	}

	// **注册必须放在伪装站启动之后**。
	//
	// DelNode 是「先从 map 取出、再 close()」：如果把注册提前，面板在
	// 两者之间删节点就会读到 n（此时 n.masq 还是 nil）、close 返回、然后
	// 本协程继续 startMasquerade 起一个**没人持有**的监听 —— 端口泄漏，
	// 且重建同名节点时 bind 失败，日志只说「伪装站启动失败」。
	// 借 f.mu 建立 happens-before：注册写在锁内，读取也在锁内，
	// 于是 DelNode 看到的 n.masq 一定是最终值（无数据竞争）。
	f.mu.Lock()
	f.nodes[tag] = n
	f.mu.Unlock()

	log.WithFields(log.Fields{
		"tag":        tag,
		"listen":     srv.Addr(),
		"send_mode":  srv.SendMode(),
		"up_mbps":    info.Flowtls.UpMbps,
		"down_mbps":  info.Flowtls.DownMbps,
		"masquerade": n.masq != nil,
	}).Info("flowtls 节点已启动")
	return nil
}

// startMasquerade 在同一个端口起一个真证书 HTTPS 站点，并接入方案 B 的 ClientHello 静默接管。
//
// 方案 B 不再依赖 SYN ISN 标记，所有新连接的三次握手由本伪装站的内核 TCP 栈完成，
// 因此证书缺失或端口监听失败必须直接返回错误。
func (n *node) startMasquerade(host string, port uint16, cert *conf.CertConfig) error {
	if cert == nil || cert.CertFile == "" || cert.KeyFile == "" {
		return fmt.Errorf("flowtls: 未配置 CertFile/KeyFile，方案 B 必须开启同端口伪装站")
	}

	masq, err := ft.NewMasquerade(host, port, ft.MasqueradeConfig{
		CertificatePath: cert.CertFile,
		KeyPath:         cert.KeyFile,
		Takeover:        n.server.TakeoverClientHello,
	}, &logrusLogger{tag: n.tag})
	if err != nil {
		return fmt.Errorf("flowtls: 伪装站启动失败: %w", err)
	}

	n.masq = masq
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		masq.Serve()
	}()

	// 同端口叠加真实 HTTP/3 伪装站：未认证 UDP 探测报文（如 curl --http3）经
	// MasqueradePacketConn 分流给 quic-go/http3，与上方 TCP HTTPS 共用同一份真证书。
	if pconn := n.server.MasqueradePacketConn(); pconn != nil {
		h3m, h3err := startH3Masquerade(pconn, cert.CertFile, cert.KeyFile, n.tag)
		if h3err != nil {
			log.WithField("tag", n.tag).Warnf("flowtls(h3): 同端口 HTTP/3 伪装站启动失败（不影响隧道）: %v", h3err)
		} else {
			n.h3Masq = h3m
		}
	}
	return nil
}

// DelNode 关闭节点并停止其所有会话。
func (f *Flowtls) DelNode(tag string) error {
	f.mu.Lock()
	n, ok := f.nodes[tag]
	delete(f.nodes, tag)
	f.mu.Unlock()
	if !ok {
		return nil
	}
	n.close()
	return nil
}

func (n *node) close() {
	if n.cancel != nil {
		n.cancel()
	}
	// 先关伪装站：它只是隧道的外壳，留着会占住端口让重建失败。
	if n.h3Masq != nil {
		n.h3Masq.Close()
	}
	if n.masq != nil {
		n.masq.Close()
	}
	if n.server != nil {
		_ = n.server.Close()
	}
	// **不能无限等**：只要有一个协程卡住，DelNode 就永不返回，
	// 调用方（node/task.go 的重载分支）就走不到 AddNode，
	// 节点从此不在这台机器上存在（端口不再监听），而进程看起来完全正常。
	// 2026-12-10 真机事故就是这么发生的：面板把带宽从 200 改成 150，
	// 热重载卡死，全站断线 14 分钟。
	//
	// 真正的根因已在 handleStream 里修掉（把目标连接挂到 ctx 上），
	// 这里再加一道上限：万一将来又出现新的阻塞点，也只是泄漏几个协程，
	// 而不是让整个节点永久消失。
	done := make(chan struct{})
	go func() {
		n.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(nodeCloseTimeout):
		log.WithFields(log.Fields{"tag": n.tag}).
			Warn("flowtls: 节点关闭超时，仍有协程未退出；继续重建节点以免节点消失")
	}
}

// AddUsers 把面板用户加进 flowtls 凭据表。
//
// **密码 = 用户 uuid**：与 hysteria2 / anytls 完全一致。
// flowtls 服务端会把「命中的凭据明文」当作连接的用户标识
// （见 flowtls/quic.Server.CredentialOf），所以这里传 uuid
// 才能让上层的流量统计与限速按用户生效。
func (f *Flowtls) AddUsers(p *vCore.AddUsersParams) (int, error) {
	n, ok := f.node(p.Tag)
	if !ok {
		return 0, fmt.Errorf("flowtls: 节点 %s 不存在", p.Tag)
	}
	passwords := make([]string, 0, len(p.Users))
	for _, u := range p.Users {
		n.setUser(u.Uuid, u.Id)
		passwords = append(passwords, u.Uuid)
	}
	if err := n.server.AddPasswords(passwords); err != nil {
		return 0, err
	}
	return len(passwords), nil
}

// DelUsers 删除面板用户。
//
// flowtls 的 RemovePasswords 会**主动关闭**使用该凭据的现有会话：
// 只从表里删掉的话，密钥已经在内存里，被删的用户能继续用完这条连接 ——
// 那是计费漏洞。
func (f *Flowtls) DelUsers(users []panel.UserInfo, tag string, _ *panel.NodeInfo) error {
	n, ok := f.node(tag)
	if !ok {
		return nil
	}
	passwords := make([]string, 0, len(users))
	for _, u := range users {
		n.delUser(u.Uuid)
		n.counter.Delete(u.Uuid)
		passwords = append(passwords, u.Uuid)
	}
	return n.server.RemovePasswords(passwords)
}

// GetUserTrafficSlice 返回待上报的流量（并按要求清零）。
func (f *Flowtls) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	n, ok := f.node(tag)
	if !ok {
		return nil, nil
	}
	out := make([]panel.UserTraffic, 0)
	n.counter.Counters.Range(func(key, value interface{}) bool {
		uuid := key.(string)
		storage := value.(*counter.TrafficStorage)
		up := storage.UpCounter.Load()
		down := storage.DownCounter.Load()
		// 与其它 core 一致：低于阈值的条目不上报。
		if up+down <= n.reportMin {
			return true
		}
		if reset {
			storage.UpCounter.Store(0)
			storage.DownCounter.Store(0)
		}
		uid := n.uidOf(uuid)
		if uid == 0 {
			// 用户已被删除：清掉残留计数，避免表无限增长。
			n.counter.Delete(uuid)
			return true
		}
		out = append(out, panel.UserTraffic{
			UID:      uid,
			Upload:   up,
			Download: down,
		})
		return true
	})
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// mbpsToBPS 把 Mbps 换算成字节/秒；0 交给协议层用默认值（1 Gbps）。
func mbpsToBPS(mbps int) uint64 {
	if mbps <= 0 {
		return 0
	}
	return uint64(mbps) * 1000 * 1000 / 8
}
