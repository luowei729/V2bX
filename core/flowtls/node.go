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
	ftquic "github.com/luowei729/flowtls/quic"
)

// node 是一个 FlowTLS 节点（= 一个监听端口 + 一组凭据）。
type node struct {
	tag    string
	server *ftquic.Server

	// masq 是同端口的真证书网站（抗主动端口探测）。
	//
	// 与 sing-box 适配层共用库里的同一份实现（flowtls/masquerade.go），
	// 所以两边看到的响应头、状态码、超时完全一致——
	// 关掉时不需要重启也能被探测到不同，所以不能只在一侧实现。
	//
	// 没有证书时保持 nil（只跑隧道），有证书且有站点就 Serve。
	masq *ft.Masquerade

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

	// stats 控制 QUIC 路径统计日志的节流（见 statsThrottle）。
	stats statsThrottle
}

// statsThrottle 决定一条路径统计要不要打日志。
//
// # 为什么需要
//
// OnStats 是「每 2 秒 × 每个连接」一次回调。原样全打的话，
// debug 常开时它是最大的日志来源：实测 242 字节/行 × 30 行/分
// ≈ 7 KB/分/连接，即 **10 MB/天/连接**。10 个客户端常连就是 100 MB/天，
// 50 MB×3 的轮转一天就转完，排查时「刚才的日志」早就被冲掉了。
//
// 而空闲时那些行几乎完全相同（inflight=0、lost 不动、cwnd 只差几十字节），
// 没有任何信息量 —— 真正的信息在**变化**里。
//
// # 什么时候打
//
//   - 首次（建立基线）
//   - srtt 变化 > 25% 或 > 30ms（链路质量变了）
//   - 出现新的丢包（loss_pct 从 0 变非 0，或 lost 增量 > 0）
//   - win_cap 变化（Brutal 协商值变了，说明对端带宽配置改了）
//   - 连接数变化（有人连上或断开）
//   - 距上次打印 ≥ 60 秒（心跳：保证长期稳定也有记录，不然排查时
//     会以为「统计停了」）
//
// 效果：稳定的空闲连接从 30 行/分降到 1 行/分，**量级降一个数量级**；
// 而链路上真正出问题时（RTT 跳升、开始丢包）仍然会立即打出来。
type statsThrottle struct {
	mu   sync.Mutex
	last map[string]*statsSnapshot
}

// statsSnapshot 是上一次打日志时的关键字段。
type statsSnapshot struct {
	srtt   time.Duration
	winCap uint64
	lost   uint64
	conns  int
	at     time.Time
}

const (
	// statsHeartbeat 是最长静默时间：再稳定也要打一行，
	// 否则日志里看不到「统计还活着」。
	statsHeartbeat = 60 * time.Second
	// statsRTTDelta / statsRTTPct 是 RTT 变化的判定阈值，两者满足其一即打。
	statsRTTDelta = 30 * time.Millisecond
	statsRTTPct   = 25
	// statsMaxPeers 是节流表的容量上限，超出时清掉最旧的条目。
	// 不设上限的话，长期运行 + 大量短连接会让这张表无限增长。
	statsMaxPeers = 256
)

// shouldLog 返回 true 表示这条统计值得打一行日志。
func (t *statsThrottle) shouldLog(s ftquic.PathStats) bool {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.last == nil {
		t.last = make(map[string]*statsSnapshot)
	}

	prev, seen := t.last[s.Remote]
	if !seen {
		// 新连接：先建立基线
		t.last[s.Remote] = &statsSnapshot{
			srtt: s.SmoothedRTT, winCap: s.WinCap, lost: s.LostPackets,
			conns: s.Conns, at: now,
		}
		t.evictLocked(now)
		return true
	}

	if !shouldReportStats(prev, s, now) {
		return false
	}

	prev.srtt = s.SmoothedRTT
	prev.winCap = s.WinCap
	prev.lost = s.LostPackets
	prev.conns = s.Conns
	prev.at = now
	return true
}

// shouldReportStats 是纯判定函数（单独提出来便于单测）。
func shouldReportStats(prev *statsSnapshot, s ftquic.PathStats, now time.Time) bool {
	// 出现新的丢包：这是最需要立刻看到的
	if s.LostPackets > prev.lost {
		return true
	}
	// 协商带宽变化
	if s.WinCap != prev.winCap {
		return true
	}
	// 连接数变化
	if s.Conns != prev.conns {
		return true
	}
	// RTT 明显变化（绝对值或相对值任一超阈）
	delta := s.SmoothedRTT - prev.srtt
	if delta < 0 {
		delta = -delta
	}
	if delta > statsRTTDelta {
		return true
	}
	if prev.srtt > 0 && int(delta)*100 > int(prev.srtt)*statsRTTPct {
		return true
	}
	// 心跳：再稳定也要留一行
	return now.Sub(prev.at) >= statsHeartbeat
}

// evictLocked 在表超限时清掉过旧的条目（调用方必须持锁）。
func (t *statsThrottle) evictLocked(now time.Time) {
	if len(t.last) <= statsMaxPeers {
		return
	}
	for k, v := range t.last {
		if now.Sub(v.at) > statsHeartbeat {
			delete(t.last, k)
		}
	}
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

	srv, err := ftquic.NewServer(ftquic.ServerOptions{
		FlowTLS: ft.ServerConfig{
			Listen:    netip.AddrPortFrom(addr, port),
			Handshake: ft.HandshakeSymbolic,
			// 凭据由面板下发：允许零用户启动，随后 AddUsers 逐个加。
			// 不加这个开关会被协议层拒绝启动（静态配置必须写密码）。
			DynamicUsers: true,
			// ISNMark=0 表示两端各自从 password 派生，部署间自动不同；
			// 面板填了具体值就按填的来（与已冻结的部署对齐）。
			ISNMark: info.Flowtls.ISNMark,
			// 传输层日志直接进 V2bX 的 logrus：受 Log.Level 控制。
			Logger: &logrusLogger{tag: tag},
		},
		// 与 hysteria2 同一对：up 限本端发送，down 回给客户端限它的发送。
		SendBPS:    mbpsToBPS(info.Flowtls.UpMbps),
		ReceiveBPS: mbpsToBPS(info.Flowtls.DownMbps),
		// OnStats 每 2 秒回调一次 QUIC 路径统计。
		//
		// **必须接**：这是排查「慢」与「丢包」的唯一数据源 ——
		// rtt/srtt 看链路，cwnd/inflight 看窗口是否被压住，
		// lost/loss_pct 看真实丢包，win_cap 看 Brutal 协商到了多少。
		//
		// 字段名与格式**逐字对齐 sing-box 适配层**（见其 inbound.go 的
		// onStats）：同一个协议在两个宿主里日志长得不一样，运维就得
		// 学两套，而这两处本来是同一次统计。
		//
		// 用 Debug 级，并且**带节流**（见 statsThrottle）：
		// OnStats 是「每 2 秒 × 每个连接」一行，常开时是最大日志源。
		// 实测 242 字节/行 × 30 行/分 ≈ 10 MB/天/连接，而空闲时那行
		// 几乎不变（inflight=0、lost 不动、cwnd 只差几十字节）。
		OnStats: func(s ftquic.PathStats) {
			if !n.stats.shouldLog(s) {
				return
			}
			log.WithField("tag", tag).Debugf(
				"flowtls: QUIC 路径统计 peer=%s rtt=%v srtt=%v cwnd=%d inflight=%d "+
					"sent=%d lost=%d loss_pct=%d win_cap=%d conns=%d",
				s.Remote, s.RTT.Round(time.Millisecond), s.SmoothedRTT.Round(time.Millisecond),
				s.Cwnd, s.InFlight, s.SentPackets, s.LostPackets,
				s.LossPct, s.WinCap, s.Conns)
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

	// 同端口真证书网站：让「TCP 握手 + TLS 握手」看起来是普通 web 服务。
	//
	// 位置放在隧道就绪之后：伪装站失败**不应**导致节点起不来，
	// 否则一个证书路径写错就把整台机器的代理打挂。
	n.startMasquerade(listenIP, port, config.CertConfig)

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

// startMasquerade 在同一个端口起一个真证书 HTTPS 站点。
//
// 不做这件事的后果：主动探测方连上端口后看到「TCP 能连、TLS 不应答」，
// 这是最直接的代理特征。伪包已被防火墙 DROP，剩下的连接落到这里，
// 于是探测方看到的是一个正常的 nginx 首页。
//
// 默认页就是内置的 nginx 欢迎页（见 flowtls/web/index.html）：
// 用自建页面反而会成为跨部署的公开指纹。
//
// 失败只记日志：证书缺失/端口被占用都是常见情况，
// 节点继续只跑隧道，与没有伪装站时行为一致。
func (n *node) startMasquerade(host string, port uint16, cert *conf.CertConfig) {
	if cert == nil || cert.CertFile == "" || cert.KeyFile == "" {
		log.WithField("tag", n.tag).
			Warn("flowtls: 未配置 CertFile/KeyFile，跳过同端口伪装站（主动探测可直接识别）")
		return
	}

	masq, err := ft.NewMasquerade(host, port, ft.MasqueradeConfig{
		CertificatePath: cert.CertFile,
		KeyPath:         cert.KeyFile,
	}, &logrusLogger{tag: n.tag})
	if err != nil {
		log.WithField("tag", n.tag).
			Warnf("flowtls: 伪装站启动失败（节点仍可用，但端口探测会暴露）: %v", err)
		return
	}

	n.masq = masq
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		masq.Serve()
	}()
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
	if n.masq != nil {
		n.masq.Close()
	}
	if n.server != nil {
		_ = n.server.Close()
	}
	n.wg.Wait()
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
