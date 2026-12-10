//go:build flowtls

package flowtls

// 本文件钉住 2026-12-10 的真机事故：面板改一次带宽，节点从机器上彻底消失。
//
// 事故链条：
//
//	面板改配置 → Node changed, reload → DelNode → node.close()
//	  → n.wg.Wait() 永久阻塞（某个协程卡在 dst.Read()）
//	  → DelNode 不返回 → 调用方走不到 AddNode
//	  → 端口不再监听，而进程、日志都看起来正常
//
// 两道防线各有一条用例：
//  1. handleStream 把目标连接挂到节点 ctx 上（关节点就能打断 dst.Read）；
//  2. close() 的等待有上限（即使将来出现新的阻塞点，节点也能重建）。

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/InazumaV/V2bX/common/counter"
	quicgo "github.com/sagernet/quic-go"
)

// TestCloseReturnsEvenIfGoroutineStuck 钉住「close() 不能无限等」。
//
// 用一个永不返回的协程模拟「卡在 dst.Read() 的 pipeStream」，
// close() 必须在 nodeCloseTimeout 之后返回，而不是永远挂住。
func TestCloseReturnsEvenIfGoroutineStuck(t *testing.T) {
	// 把上限调小，否则这条用例要跑满 10 秒。
	old := nodeCloseTimeout
	nodeCloseTimeout = 300 * time.Millisecond
	defer func() { nodeCloseTimeout = old }()

	ctx, cancel := context.WithCancel(context.Background())
	n := &node{tag: "test", ctx: ctx, cancel: cancel}

	// 模拟卡死的转发协程：它不看 ctx，只能靠 close() 的上限兜底。
	never := make(chan struct{})
	defer close(never) // 用例结束时放它走，避免 goroutine 泄漏到其它用例
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		<-never
	}()

	start := time.Now()
	done := make(chan struct{})
	go func() {
		n.close()
		close(done)
	}()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed < nodeCloseTimeout {
			t.Fatalf("close() 在 %v 就返回了，说明它没有真正等待协程", elapsed)
		}
	case <-time.After(nodeCloseTimeout + 3*time.Second):
		t.Fatal("close() 永久阻塞：面板改配置会让节点消失")
	}
}

// TestCloseReturnsImmediatelyWhenClean 钉住正常路径不被上限拖慢。
//
// 所有协程都能正常退出时，close() 必须立刻返回——
// 否则每次面板改配置都要白等 10 秒。
func TestCloseReturnsImmediatelyWhenClean(t *testing.T) {
	old := nodeCloseTimeout
	nodeCloseTimeout = 5 * time.Second
	defer func() { nodeCloseTimeout = old }()

	ctx, cancel := context.WithCancel(context.Background())
	n := &node{tag: "test", ctx: ctx, cancel: cancel}

	// 一个正常响应 ctx 的协程（与 acceptLoop 的退出方式一致）。
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		<-ctx.Done()
	}()

	start := time.Now()
	n.close()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("干净关闭耗时 %v，应远小于上限", elapsed)
	}
}

// TestProxyStreamUnblocksOnNodeClose 钉住「关节点能打断正在转发的流」。
//
// 这条用例直接调用**真实实现** proxyStream（不是复制它的逻辑），
// 所以把 watcher 删掉就会失败——这正是 2026-12-10 事故的回归门禁。
//
// 场景还原：目标是一条 keep-alive 长连接，既不发数据也不会自己关；
// 节点关闭时必须能打断它，否则 pipeStream 永不返回、close() 永久阻塞。
func TestProxyStreamUnblocksOnNodeClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &node{
		tag:     "test",
		ctx:     ctx,
		cancel:  cancel,
		counter: counter.NewTrafficCounter(),
	}

	// 假流：Read 阻塞（模拟客户端不再发数据），Write 丢弃，Close 让 Read 返回。
	fs := newFakeStream()
	// 假目标：Read 一直阻塞到 Close（模拟 keep-alive 长连接）。
	dst := newFakeIdleConn()

	returned := make(chan struct{})
	go func() {
		n.proxyStream(fs, dst, "test-user")
		close(returned)
	}()

	// 确认它真的在阻塞（否则这条用例什么也没证明）。
	select {
	case <-returned:
		t.Fatal("proxyStream 不该在节点关闭前返回")
	case <-time.After(150 * time.Millisecond):
	}

	// 关节点 → 必须能打断两边。
	cancel()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("节点关闭后 proxyStream 仍未返回：DelNode 会永久阻塞，节点消失")
	}
}

// fakeStream 是一个「读阻塞、写丢弃」的假流。
//
// Read 只在 Close/CancelRead 之后返回，用来模拟「客户端这条流暂时没有数据」。
type fakeStream struct {
	closed chan struct{}
	once   sync.Once
}

func newFakeStream() *fakeStream {
	return &fakeStream{closed: make(chan struct{})}
}

func (f *fakeStream) Read(b []byte) (int, error) {
	<-f.closed
	return 0, net.ErrClosed
}

func (f *fakeStream) Write(b []byte) (int, error) { return len(b), nil }

func (f *fakeStream) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// CancelRead 与 quic-go 的语义一致：只终止读方向。
func (f *fakeStream) CancelRead(quicgo.StreamErrorCode) { _ = f.Close() }

// fakeIdleConn 是一个「不发数据、只在 Close 后让 Read 报错」的假连接。
//
// 不用 net.Pipe：它的 Close 语义与真实 TCP 不同（对端也会收到错误），
// 而这里要精确模拟「目标端既不写也不关，只等本地主动关」。
type fakeIdleConn struct {
	closed chan struct{}
	once   sync.Once
}

func newFakeIdleConn() *fakeIdleConn {
	return &fakeIdleConn{closed: make(chan struct{})}
}

func (f *fakeIdleConn) Read(b []byte) (int, error) {
	<-f.closed
	return 0, net.ErrClosed
}

func (f *fakeIdleConn) Write(b []byte) (int, error) { return len(b), nil }

func (f *fakeIdleConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeIdleConn) LocalAddr() net.Addr              { return fakeAddr{} }
func (f *fakeIdleConn) RemoteAddr() net.Addr             { return fakeAddr{} }
func (f *fakeIdleConn) SetDeadline(time.Time) error      { return nil }
func (f *fakeIdleConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakeIdleConn) SetWriteDeadline(time.Time) error { return nil }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "fake" }
func (fakeAddr) String() string  { return "fake" }
