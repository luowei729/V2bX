// Package flowtls 是 V2bX 的 FlowTLS core。
//
// # 为什么是独立 core，而不是复用 core/sing
//
// FlowTLS 是「raw socket 上跑伪 TCP + QUIC」，它自己开 AF_PACKET /
// IPPROTO_RAW 收发报文，**不占用内核的 TCP/UDP 端口**。sing-box 的 inbound
// 抽象是为「内核 listener」设计的（listen/bind 由内核完成），
// 把 flowtls 塞进 core/sing 需要：
//
//   1. 把 V2bX 依赖的 sing-box 换成上游 1.14 —— 实测会让整个项目编译不过：
//      上游 1.14 移除了所有 `Inbound.AddUsers`、`InboundManager.Remove`、
//      `RealityOptions.Xver`，而 V2bX 的「用户热更新」整套设计都建立在
//      wyx2685 fork 的补丁上；
//   2. 或者给第三方 fork 再打一堆补丁 —— 维护成本落在别人仓库里。
//
// 独立 core 与 core/hy2 完全同构（那个也是绕过 sing-box 直接调 hysteria 库），
// 代价只是自己实现「地址帧 → dial → 转发」，而那正是 FlowTLS 库暴露的能力。
// 好处是：**零改动 core/sing、零改动 go.mod 里的 sing-box 版本**，
// 其它协议与 V2bX 本身的升级路径完全不受影响。
//
// # 与 sing-box 适配层的对齐
//
// 服务端行为与 sing-box/protocol/flowtls/inbound.go 一致：
//   - 流首帧是 `[len u16][ATYP][ADDR][PORT]`；
//   - UDP 走 RFC 9221 DATAGRAM，帧格式见 flowtls/udp.go；
//   - 每条 QUIC 连接对应一个客户端（一个伪 TCP 四元组），
//     连接内多流复用；
//   - 用户身份 = 凭据明文（v2board 把用户 uuid 当密码下发）。
package flowtls

import (
	"context"
	"strings"
	"sync"

	"github.com/InazumaV/V2bX/conf"
	vCore "github.com/InazumaV/V2bX/core"
)

var _ vCore.Core = (*Flowtls)(nil)

// Flowtls 是 core.Core 的 FlowTLS 实现。
type Flowtls struct {
	mu     sync.RWMutex
	nodes  map[string]*node
}

func init() {
	vCore.RegisterCore("flowtls", New)
}

func New(c *conf.CoreConfig) (vCore.Core, error) {
	return &Flowtls{
		nodes: make(map[string]*node),
	}, nil
}

func (f *Flowtls) Type() string { return "flowtls" }

func (f *Flowtls) Protocols() []string { return []string{"flowtls"} }

// Start 不做任何事：节点在 AddNode 里各自建监听。
//
// 这与 core/hy2 一致：面板模式下「有哪些节点」由 AddNode 决定，
// core 级 Start 没有可启动的东西。
func (f *Flowtls) Start() error { return nil }

func (f *Flowtls) Close() error {
	f.mu.Lock()
	nodes := make([]*node, 0, len(f.nodes))
	for _, n := range f.nodes {
		nodes = append(nodes, n)
	}
	f.nodes = make(map[string]*node)
	f.mu.Unlock()
	for _, n := range nodes {
		n.close()
	}
	return nil
}

func (f *Flowtls) node(tag string) (*node, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n, ok := f.nodes[tag]
	return n, ok
}

// isAuthError 判断错误是否只是「对端断开」这类正常结束。
//
// 不这样做的话，客户端每关一次浏览器就会在日志里留下一条 ERROR，
// 真正的故障会被淹没。
func isAuthError(err error) bool {
	if err == nil {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "server closed") ||
		strings.Contains(msg, "session closed")
}

// ctxOf 返回节点的生命周期上下文（供转发协程感知关闭）。
func (n *node) ctxOf() context.Context { return n.ctx }
