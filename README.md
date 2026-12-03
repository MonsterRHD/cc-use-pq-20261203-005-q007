# 便民终端 TLS 证书使用窗口核验

流动便民服务点的终端可能使用不同的受信根，且长时间停机后时钟有偏差。该工具根据已登记采集方签署的终端记录，判断其看到的服务证书链在什么时间能作为可用证据。输出可供排定换证维护窗口、查找涉及某个证书的终端组、跟进不兼容及复查当时证据。

工具只消费本地 JSON。它不探测网络、不连接 TLS 服务，也不解析真实证书。来件的 pathVerified 表示受信采集方曾核验所声明的证书路径；本工具验证采集签名，再按终端政策核对链条关系、服务名称、信任锚、TLS 版本、加密套件、证书用途及允许算法。示例使用合成摘要、自生成的短期采集签名密钥和 .example 域名。SQLite 库与 CLI 依托本机账户和文件权限。请求中的操作员标识由调用方提供。

## 运行

使用 Node.js 22.23.4 和内置 SQLite。无需第三方应用包。执行 `node --disable-warning=ExperimentalWarning bin/trust.mjs --help` 查看入口。选项 `--db` 在命令前指定本地数据库，每次请求从标准输入读一个 UTF-8 JSON 对象，结果在标准输出，失败时错误码与消息在标准错误。常规办理使用系统时间，`--at` 可为同一组离线材料提供受控核验时间。所有对外时间为带毫秒的 UTC。读请求可带 `reference` 和 `knownAt` 检查有效时刻与来件入账的区别，默认只使用参考时刻已经入账的信息。

可运行 `npm test`、`npm run build` 和 `npm run acceptance`。最后一个命令用示例材料实际办理初始登记、两组终端核验、合法换证、证书临界状态、跨站隔离和审计重放。

## 关键输入

- `initialize` 接收 `id`、`effectiveAt`、`observers`、`profiles` 和 `sites`。采集方登记 `id`、SPKI DER 的无填充 Base64URL 公钥 `publicKey` 和管辖 `sites`。每站值为 `id` 和 `services`，服务含 `id`、实际 TLS `hostname` 和适用终端组 `profiles`。终端组以 `id`、`roots`、`versions`、`signatures`、`ciphers`、`maxChain`、`maxEvidenceMinutes`、`maxClockUncertaintySeconds`、`minimumRemainingMinutes` 定义当前信任和提前维护要求。
- `ingest` 接收 `body` 与 `signature`。签名使用 Ed25519 与 `messageFor` 的固定消息格式。来件 body 含 `id`、`observer`、由 `site/service/profile` 构成的 `scope`、`capturedAt`、`sni`、`clock` 和 `reply`。时钟偏移为 `offsetLowSeconds` 与 `offsetHighSeconds`，误差上界随 `driftPpm` 增长。超时 reply 只声明 `kind=timeout`。完整握手声明 `kind=handshake`、`tlsVersion`、`cipher`、`anchor`、`pathVerified` 和从叶证书开始的 `chain`，列表省略根。每个证书摘要含 `id`、`issuer`、`notBefore`、`notAfter`、`signature`、`usage` 和名称数组 `names`。摘要使用小写 64 位十六进制。
- `readiness` 接受 `scope`。完全在证书有效期内并且仍有充足时间时显示 safe，接近维护期限时显示 maintenance_due。如果时钟范围跨过证书边界，显示 clock_uncertain。超时、明确不合规、观测过期、同刻冲突和从未有证据各有独立结果。可用窗口右端不含边界，证据有自己的有效期，即使证书尚未过期也要补采。
- `fleet` 可按站点、服务、终端组筛选并给出最近的安全使用期限。`certificate-use` 接受 `certificate` 摘要和相同筛选，区分现行依据包含该证书、曾在当前来件看到但不合规、另有安全路径，以及当前未确认。`timeline` 接受 `scope`、`start`、`end`，显示当时已知来件所能给出的状态区间，最长十四天。

## 办理与复查

- `policy-propose` 接受 `id`、`operator`、`expectedPolicy`、完整 `candidate`。影响预览将现有证据与候选约束对照，结果不赋予新政策使用资格。另一位操作员用 `policy-resolve` 提交 `id`、`operator`、`decision`、`reportDigest`。影响证据已发生改变须重新提案。批准时若生效会中断已预约窗口，需要调整排期。新版本生效后须用新版本下的观察获得现行依据。
- `maintenance-check` 与 `maintenance-book` 接受 `id`、`operator`、`start`、`end`，以及由 `scope` 和 `expectedLeaf` 组成的 `targets`。预约时每个终端组必须有覆盖窗口的依据，同一终端组不能重复占用。使用 `maintenance-close` 提交 `id`、`operator`、`decision`，窗口开始后每组独立取得可用的新证书观察才能确认 complete。cancel 只记录取消。
- `finding-open` 接受 `id`、`operator`、`scope`、`owner`。明确异常才可登记，同一核验范围只有一个未处置事项。经办人用 `finding-resolve` 提交 `id`、`operator`、`decision`、`reason`。recovered 需要登记以后采集的安全证据，closed 只记办结理由。
- `observation`、`proposal`、`maintenance`、`finding` 用 `id` 查办结状态和依据。`audit` 通过 `after` 与 `limit` 分页，并返回当前锚点。独立保存锚点后可以使用 `verify` 的 `anchor` 参数确认日志未被截断到该点以前。工具在内存重放历史业务操作，以检查有内容的记录和业务判断能否得到同一条日志。外部锚点及数据库文件的可信访问权限仍需由使用方管理。
