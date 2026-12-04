# Build go
FROM golang:1.25.5-alpine AS builder
WORKDIR /app
COPY . .
ENV CGO_ENABLED=0
RUN GOEXPERIMENT=jsonv2 go mod download
RUN GOEXPERIMENT=jsonv2 go build -v -o V2bX -tags "sing xray hysteria2 flowtls flowtls_olddeps with_quic with_grpc with_utls with_wireguard with_acme with_gvisor"

# Release
FROM  alpine
# 安装必要的工具包
#
# **nftables / iproute2 是 FlowTLS 的运行时硬依赖**：
# flowtls 用 raw socket 自己收发伪 TCP，但必须用 nft 规则把同端口的
# 伪造包从内核手里"抢"下来（否则内核会回 SYN-ACK/RST，隧道完全不通），
# 而 `nft` 只用 exec 调用，不静态链接。缺了它启动时会报
# "服务端缺少可用的防火墙后端"，节点直接起不来。
# iproute2 提供 ip/ss，便于容器内排查。
#
# 同时容器需要 NET_RAW + NET_ADMIN：
#   NET_RAW   —— AF_PACKET / IPPROTO_RAW 收发
#   NET_ADMIN —— 往 host netns 写 nft 表
# docker-compose.yml 里已声明 cap_add（见该文件注释）。
RUN  apk --update --no-cache add tzdata ca-certificates nftables iproute2 \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
RUN mkdir /etc/vb/
COPY --from=builder /app/V2bX /usr/local/bin/vb

ENTRYPOINT [ "vb", "server", "--config", "/etc/vb/config.json"]
