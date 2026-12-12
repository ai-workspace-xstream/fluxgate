# L4 SNI 分流（统一 443）

## 状态

已实现**单节点**范围（P1-P2）。配置校验会拒绝蜂群溢出、对等内部端口和 REALITY 健康探测配置。

## 行为

配置 `l4_split` 后：

1. FluxGate 绑定公网监听（通常 `:443`）。
2. 对每个 TCP 连接 **peek** TLS ClientHello（不消费、不改写字节）并解析 SNI。
3. SNI 属于 `sni_passthrough.server_names`：原样转发到 `local`（通常本机 Xray REALITY `127.0.0.1:8443`）。
4. 匹配 HTTPS 站点的 SNI 转发到 `https_loopback`（默认 `127.0.0.1:8444`），由现有 Pingora HTTPS 终止（方式 B），保留 ACME/动态证书、HTTP/2、308 跳转和 `/split` XHTTP。
5. 无 SNI、未知 SNI、ClientHello 超时或超长走 `default`，默认为 `https`。非 TLS 和结构无效的 ClientHello 走 `non_tls`，默认为 `close`。

未配置 `l4_split` 时行为与原先完全一致。

## 示例

见 `examples/conf.d/l4-sni-split.example.conf`。

`:443` 要求 IPv4 和 IPv6 均能绑定。仅支持 IPv4 的主机可设 `listen 0.0.0.0:443`。任一所需公网地址绑定失败时，进程启动失败。HTTPS 回环与 REALITY 的 `local` 必须填写数字回环 TCP 地址。

`max_client_hello` 包含 TLS 记录头，范围为 512 字节至 64 KiB，默认 16 KiB。`https_connect_timeout` 默认 2 秒，`https_idle_timeout` 默认 1 小时。仅当两个传输方向均无字节转发时，才累计空闲时间。

## 本 PR 限制

- 方式 B 下，Pingora 的客户端地址与发给上游的 `X-Forwarded-For` 均为回环地址。依赖客户端 IP 的日志、限流和访问控制会将这些请求视为同一来源。
- SNI 规则和超时可热重载。涉及启停 `l4_split` 或变更回环监听等监听拓扑的候选配置会整体被拒绝，当前配置保留到重启。
- 不含蜂群溢出 / Gossip / DNS GTM。
- `https_handoff in_process` 会被校验拒绝。
