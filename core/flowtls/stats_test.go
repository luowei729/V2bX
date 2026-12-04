package flowtls

// QUIC 路径统计节流的单测。
//
// 这个节流是「日志量」的唯一闸门：写错成「永远返回 true」就等于没节流
// （debug 常开时 10 MB/天/连接），写错成「永远 false」就等于统计全丢
// （排查「慢」时没有任何数据）。两个方向都要有断言。

import (
	"testing"
	"time"

	ftquic "github.com/luowei729/flowtls/quic"
)

func baseStats() ftquic.PathStats {
	return ftquic.PathStats{
		Remote:      "203.0.113.9:1234",
		RTT:         80 * time.Millisecond,
		SmoothedRTT: 80 * time.Millisecond,
		SentPackets: 1000,
		LostPackets: 5,
		LossPct:     0,
		WinCap:      12500000,
		Cwnd:        1800000,
		InFlight:    0,
		Conns:       1,
	}
}

func TestShouldReportStatsFirstSample(t *testing.T) {
	// 首次必须打：没有基线就无法判断「变化」，也会让用户以为统计没工作。
	var th statsThrottle
	if !th.shouldLog(baseStats()) {
		t.Fatal("首次采样应当打印")
	}
}

func TestShouldReportStatsStableIsSilent(t *testing.T) {
	// 完全稳定的连接：除心跳外一律静默。
	// 这是日志量能不能压下来的关键 —— 空闲时每 2 秒一行没有任何信息量。
	var th statsThrottle
	s := baseStats()
	if !th.shouldLog(s) {
		t.Fatal("首次采样应当打印")
	}
	for i := 0; i < 20; i++ {
		// 只让 sent 增长、cwnd/inflight 微动 —— 真实空闲连接的典型形态
		s.SentPackets += 3
		s.Cwnd += 1000
		s.InFlight = 0
		if th.shouldLog(s) {
			t.Fatalf("第 %d 次稳定采样不应打印（这会让 debug 日志爆掉）", i+1)
		}
	}
}

func TestShouldReportStatsDetectsNewLoss(t *testing.T) {
	// 一旦开始丢包必须立刻打：那是「变慢」的第一现场。
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)
	s.LostPackets++
	s.LossPct = 3
	if !th.shouldLog(s) {
		t.Fatal("新增丢包应当打印")
	}
}

func TestShouldReportStatsDetectsWinCapChange(t *testing.T) {
	// win_cap 变了说明 Brutal 协商结果变了（对端带宽配置改了）。
	// 用户改了 up_mbps/down_mbps 却「感觉没生效」时，靠这行确认。
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)
	s.WinCap = 6250000 // 100 Mbps -> 50 Mbps
	if !th.shouldLog(s) {
		t.Fatal("win_cap 变化应当打印")
	}
}

func TestShouldReportStatsDetectsConnsChange(t *testing.T) {
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)
	s.Conns = 2
	if !th.shouldLog(s) {
		t.Fatal("连接数变化应当打印")
	}
}

func TestShouldReportStatsDetectsRTTJump(t *testing.T) {
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)
	s.SmoothedRTT = 200 * time.Millisecond // 80 -> 200
	if !th.shouldLog(s) {
		t.Fatal("RTT 大幅跳升应当打印")
	}
}

func TestShouldReportStatsIgnoresSmallRTTJitter(t *testing.T) {
	// 5ms 抖动在 80ms 基线上属于正常波动，不该打。
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)
	s.SmoothedRTT = 85 * time.Millisecond
	if th.shouldLog(s) {
		t.Fatal("小幅 RTT 抖动不应打印")
	}
}

func TestStatsHeartbeat(t *testing.T) {
	// 心跳：完全稳定的连接也要定期留痕，否则排查时会误判「统计停了」。
	var th statsThrottle
	s := baseStats()
	th.shouldLog(s)

	prev := th.last[s.Remote]
	now := prev.at.Add(statsHeartbeat + time.Second)
	if !shouldReportStats(prev, s, now) {
		t.Fatal("超过心跳间隔应当打印")
	}
	// 未到心跳间隔则静默
	if shouldReportStats(prev, s, prev.at.Add(statsHeartbeat-time.Second)) {
		t.Fatal("未到心跳间隔不应打印")
	}
}

func TestStatsThrottlePerPeer(t *testing.T) {
	// 节流必须按 peer 独立：一个连接空闲不能把另一个连接的日志吃掉。
	var th statsThrottle
	a := baseStats()
	b := baseStats()
	b.Remote = "203.0.113.10:5678"

	if !th.shouldLog(a) {
		t.Fatal("peer A 首次应当打印")
	}
	if !th.shouldLog(b) {
		t.Fatal("peer B 首次应当打印（不能因为 A 打过就静默）")
	}
}

func TestStatsThrottleEvicts(t *testing.T) {
	// 表不能无限增长：大量短连接会不断加新 key。
	var th statsThrottle
	for i := 0; i < statsMaxPeers+50; i++ {
		s := baseStats()
		s.Remote = "198.51.100." + itoa(i%250) + ":" + itoa(1000+i)
		th.shouldLog(s)
	}
	if len(th.last) > statsMaxPeers*2 {
		t.Fatalf("节流表未被清理：%d 条", len(th.last))
	}
}

// itoa 避免为了一个数字引入 strconv（本文件只用来造不同的 peer 字符串）。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
