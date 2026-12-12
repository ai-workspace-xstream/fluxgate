# L4 SNI 分流（统一 443）

## 状态

已实现**单节点**范围（P1-P2）。蜂群溢出、对等内部端口、REALITY 健康探测配置可解析但**尚未生效**。

## 行为

配置 `l4_split` 后：

1. FluxGate 绑定公网监听（通常 `:443`）。
2. 对每个 TCP 连接 **peek** TLS ClientHello（不消费、不改写字节）并解析 SNI。
3. SNI 属于 `sni_passthrough.server_names`：原样转发到 `local`（通常本机 Xray REALITY `127.0.0.1:8443`）。
4. 其他 SNI：转发到 `https_loopback`（默认 `127.0.0.1:8444`），由现有 Pingora HTTPS 终止（方式 B），保留 ACME/动态证书、HTTP/2、308 跳转和 `/split` XHTTP。

未配置 `l4_split` 时行为与原先完全一致。

## 示例

见 `examples/conf.d/l4-sni-split.example.conf`。

## 本 PR 限制

- HTTPS 交接仅方式 B（回环）；上游看到的客户端地址为回环地址。
- 不含蜂群溢出 / Gossip / DNS GTM。
- `https_handoff in_process` 会被校验拒绝。
