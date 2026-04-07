# sipscan6-go

面向大批量 IPv6 目标的轻量级 SIP 探测器，支持 UDP / TCP / TLS。

## 功能
- 批量读取 IPv6 目标列表
- 向指定端口发送 SIP `OPTIONS` / `REGISTER`
- 支持 `-transports UDP,TCP,TLS`
- 识别是否返回合法 `SIP/2.0` 响应
- 提取状态码、`Server` / `User-Agent`、类型（Server / Device / Unknown）
- 基于 `To-tag`、认证头和特征头做启发式指纹识别（如 Asterisk、FreeSWITCH、OpenSIPS、Kamailio、Yealink、Grandstream 等）
- UDP worker 复用 socket；TCP/TLS 按连接探测，适合大规模列表探测
- 支持带作用域的链路本地 IPv6，例如 `fe80::1%en0`

## 输入格式
每行一个目标：
- `2001:db8::1`
- `[2001:db8::1]`
- `[2001:db8::1]:5070`
- `2001:0200:0000:7825:0000:0000:0022:0008|5060`
- `fe80::1%en0`

空行和 `#` 注释会被忽略。

## 用法
```bash
cd <repo-root>
go run . -input targets.txt -port 5060 -transports UDP,TCP,TLS -workers 1024 -timeout 1500ms -local-ip 2001:db8::1234
```

输出为制表符分隔：
```text
host\tport\tproto\tstatus_code\treason\ttype\tuser_agent\tfingerprint\trtt_ms
```

也可以输出 JSONL：
```bash
go run . -input targets.txt -json
```

TLS 相关选项：
- `-tls-insecure=true`：跳过证书校验，适合纯 IP 扫描
- `-tls-server-name example.com`：指定 TLS SNI / ServerName

说明：
- `-port` 或输入行中的 `|port` 会同时作用于所选 transports。
- 若要扫标准 SIP/TLS 端口，通常使用 `-port 5061` 或在输入中写 `|5061`。

## 仓库清理说明
- 运行时产物（如 `dist/`、`logs/`、`results/`、`positives/`、`summaries/`）已在 `.gitignore` 中忽略。
