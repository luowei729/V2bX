//go:build flowtls

package imports

// FlowTLS core 的编译开关。
//
// 与 sing / hysteria2 / xray 同构：只有带 `flowtls` 构建标签时才编入。
// Dockerfile 的 -tags 里加上 flowtls 即可（release 脚本已包含）。
import _ "github.com/InazumaV/V2bX/core/flowtls"
