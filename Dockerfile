# 本地一键构建（多阶段自编译）。
#
# CI **不走这个文件**：它在原生 runner 上编好二进制后，用 Dockerfile.release
# 只做打包，这样 Go 的 build cache 能跨提交复用（详见 .github/workflows/CICD.yml
# 顶部说明）。这个文件留给本地开发/离线构建用。
#
# 需要 BuildKit（Docker 23+ 默认开启；老版本请 export DOCKER_BUILDKIT=1）：
# 下面的 --mount=type=cache 是增量编译的关键，关掉它每次改一行代码都要重编
# 全部依赖包（V2bX 有 1000+ 个）。
FROM golang:1.25.5-alpine AS builder
WORKDIR /app
ENV CGO_ENABLED=0

# 先只拷依赖清单：源码改动不会让模块下载层失效。
# flowtls_mod 是 go.mod 里 replace 指向的子模块，它的 go.mod 也要一起拷。
COPY go.mod go.sum ./
COPY flowtls_mod/flowtls/go.mod ./flowtls_mod/flowtls/go.mod
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOEXPERIMENT=jsonv2 go mod download

# 再拷源码并编译。两个 cache mount 让未改动的包直接复用目标文件。
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOEXPERIMENT=jsonv2 go build -v -trimpath -o V2bX \
    -tags "sing xray hysteria2 flowtls flowtls_olddeps with_quic with_grpc with_utls with_wireguard with_acme with_gvisor"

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
