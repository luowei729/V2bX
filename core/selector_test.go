package core

// 回归测试：节点配置变更时 AddNode 会被调用**第二次**，而
// Options.RawOptions 在第一次就被置 nil（见 AddNode 的实现）。
// 对它调 json.Unmarshal 会报 "unexpected end of JSON input"，
// 上层的 nodeInfoMonitor 用 .Panic() 记录 —— 结果是「在面板里改一下
// 节点端口，vb 整个进程退出重启，所有节点一起断」。
//
// 这个文件只验证 selector 层的 nil 保护，不依赖任何真实 core。

import (
	"testing"

	"github.com/InazumaV/V2bX/api/panel"
	"github.com/InazumaV/V2bX/conf"
)

// fakeCore 记录 AddNode 收到的 Options，并模拟 flowtls 这类
// 「由 core 自己解析 RawOptions」的协议：Type() 返回自定义名字，
// 通过 Protocols() 声明支持某个节点类型。
type fakeCore struct {
	calls []*conf.Options
}

func (f *fakeCore) Start() error { return nil }
func (f *fakeCore) Close() error { return nil }
func (f *fakeCore) AddNode(tag string, info *panel.NodeInfo, config *conf.Options) error {
	// 拷一份：调用方会复用同一个 *Options
	cp := *config
	f.calls = append(f.calls, &cp)
	return nil
}
func (f *fakeCore) DelNode(tag string) error { return nil }
func (f *fakeCore) AddUsers(p *AddUsersParams) (int, error) {
	return len(p.Users), nil
}
func (f *fakeCore) GetUserTrafficSlice(tag string, reset bool) ([]panel.UserTraffic, error) {
	return nil, nil
}
func (f *fakeCore) DelUsers(users []panel.UserInfo, tag string, info *panel.NodeInfo) error {
	return nil
}
func (f *fakeCore) Protocols() []string { return []string{"fakeflow"} }
func (f *fakeCore) Type() string        { return "fakeflow" }

// TestAddNodeTwiceWithSameOptions 是本次事故的最小复现。
//
// 关键点：**同一个 *conf.Options 连续传两次**，中间不改任何东西 ——
// 这正是 nodeInfoMonitor 的行为（c.Options 是 Controller 的字段）。
func TestAddNodeTwiceWithSameOptions(t *testing.T) {
	fc := &fakeCore{}
	s := &Selector{cores: map[string]Core{"fakeflow": fc}}

	// 模拟从配置文件读出来的 Options：Core 为空，原始 JSON 待解析。
	// 走 conf.Options.UnmarshalJSON 的 default 分支（flowtls 就是这样）。
	raw := []byte(`{"ListenIP":"0.0.0.0","CertConfig":{"CertMode":"self"}}`)
	option := &conf.Options{}
	if err := option.UnmarshalJSON(raw); err != nil {
		t.Fatalf("首次解析失败: %v", err)
	}
	if option.Core != "" || len(option.RawOptions) == 0 {
		t.Fatalf("前置条件不成立: Core=%q RawOptions=%d 字节", option.Core, len(option.RawOptions))
	}

	info := &panel.NodeInfo{Type: "fakeflow", Common: &panel.CommonNode{ServerPort: 44441}}

	// 第一次：和 vb 启动时一样
	if err := s.AddNode("node-1", info, option); err != nil {
		t.Fatalf("第一次 AddNode 失败: %v", err)
	}

	// 第二次：和「在面板里改端口」触发的 reload 一样，同一份 Options 再传一次
	if err := s.AddNode("node-1", info, option); err != nil {
		t.Fatalf("第二次 AddNode 失败（RawOptions 已被置 nil 却没做保护）: %v", err)
	}

	if len(fc.calls) != 2 {
		t.Fatalf("core.AddNode 应被调用 2 次，实际 %d 次", len(fc.calls))
	}
	// 两次都要拿到可用的 Core 名（core 侧靠它判断是谁在调用）
	for i, c := range fc.calls {
		if c.Core != "fakeflow" {
			t.Fatalf("第 %d 次 AddNode 的 Core 应为 fakeflow，实际 %q", i+1, c.Core)
		}
	}
}

// TestAddNodeEmptyRawOptions 确认「RawOptions 本来就是空」也不会炸。
//
// 除了上面那次消费，还有一种入口：手写的 Options 字面量（测试/嵌入场景）。
func TestAddNodeEmptyRawOptions(t *testing.T) {
	fc := &fakeCore{}
	s := &Selector{cores: map[string]Core{"fakeflow": fc}}
	info := &panel.NodeInfo{Type: "fakeflow", Common: &panel.CommonNode{ServerPort: 1}}

	if err := s.AddNode("n", info, &conf.Options{}); err != nil {
		t.Fatalf("RawOptions 为空时不应报错: %v", err)
	}
	if len(fc.calls) != 1 || fc.calls[0].Core != "fakeflow" {
		t.Fatal("core.AddNode 未被正确调用")
	}
}

// TestAddNodeUnsupportedProtocol 确认未知类型仍然报错（不要把保护写成放行）。
func TestAddNodeUnsupportedProtocol(t *testing.T) {
	fc := &fakeCore{}
	s := &Selector{cores: map[string]Core{"fakeflow": fc}}
	info := &panel.NodeInfo{Type: "not-supported", Common: &panel.CommonNode{ServerPort: 1}}

	if err := s.AddNode("n", info, &conf.Options{}); err == nil {
		t.Fatal("不支持的协议应当报错")
	}
}
