# LLM Gateway

一个支持多上游、多协议转换的 LLM 代理网关。客户端只用配置的"别名"发请求，网关按别名路由到对应上游，在 OpenAI Chat、Anthropic Messages、OpenAI Responses 三种协议之间双向转换，转发并记录 Token 用量。

## 核心特性

- **三协议入口**：同时暴露 OpenAI Chat Completions (`/v1/chat/completions`)、Anthropic Messages (`/v1/messages`)、OpenAI Responses (`/v1/responses`)，另有图片生成 / 编辑 (`/v1/images/generations`、`/v1/images/edits`)
- **三种上游类型**：`openai`（Chat）、`anthropic`（Messages）、`openai-responses`（Responses）。入口与上游同协议时直通，不同时自动转换消息、工具调用、thinking / reasoning、SSE 流式事件
- **Codex 兼容**：支持 Codex 的 Responses Lite 请求（工具目录放在 `input` 的 `additional_tools` 里、`exec` 等 `custom` 工具），即使上游只是 Chat 协议（如 DeepSeek）也能用，见下文
- **Anthropic 自动 Prompt Caching**：上游是 Anthropic 时，网关自动补全块级缓存断点，OpenAI / Responses 客户端也能命中缓存
- **多上游管理**：按名称区分，每个上游支持多 API Key；Key 有两种使用模式（顺序循环 / 故障后切换），遇到 401 自动剔除失效 Key，遇到 402 自动换 Key 重试
- **客户端 API 密钥**：在管理面板生成或自定义密钥（每个密钥需填写名称）。配置任意密钥后，所有 `/v1/*` 请求必须携带有效密钥（`Authorization: Bearer` 或 `x-api-key`）；未配置密钥时保持开放访问。日志中以 `client_key=名称(掩码)` 标识当前请求使用的是哪个密钥
- **模型别名（严格）**：客户端只能使用 `model_alias` 里配置的别名，裸上游模型名一律返回 400。别名把请求模型名映射到上游实际模型，支持跨上游路由和独立代理出口
- **模型唯一来源 = custom_models**：每个上游的 `custom_models` 由用户手工填写或点"获取模型列表"拉取，启动 / 重载不再自动联网拉取
- **按模型代理出口**：保存 SOCKS5 代理，每个别名可独立选择出口，默认直连
- **限流恢复**按上游名称、Base URL、实际模型和 Key 分别记录 429 冷却。全部冷却时挂起请求，等待最早恢复的 Key 或客户端取消。
- **流式透传**：SSE 逐事件转发，不缓冲整条响应；上游 60 秒内没有首字会自动断开并重试一次
- **Token 统计**：记录请求数与输入 / 输出 token，按模型分类；保留今日详细统计、昨日详细统计和最近 7 天统计，持久化到 `stats.json`
- **管理面板**内嵌于网关，支持统一保存配置、从磁盘重载、实时查看请求与 Token 统计，以及上游、模型和代理出口测试。可选密码登录。

## 快速开始

从源码运行需要 Go 1.21 或更新版本。

```bash
# 直接运行（默认免登录，监听 :8000）
go run main.go

# 指定端口并启用管理面板密码
go run main.go -port 8080 -password mypass
```

默认访问 [http://localhost:8000/](http://localhost:8000/)。使用上面的带密码示例时，访问 [http://localhost:8080/](http://localhost:8080/) 并登录。`-password` 留空时无需登录。

在管理面板按以下步骤添加上游并配置别名。

1. 管理面板 → "上游配置" → 添加上游；填名称、Base URL、API Key
2. "自定义模型"字段：手工填写，或点"获取模型列表"由后端实时调用上游 `/models` 并填入
3. "模型映射" → 添加别名（请求名）→ 选上游 → 选实际模型（该上游的 `custom_models`）→ 可选代理出口
   - 别名留空时，选择模型后会自动用模型名填充别名
4. 点击底部「保存全部」后，客户端用这个别名请求 `/v1/*` 即可

## 命令行参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-port` | `8000` | 监听端口 |
| `-config` | `config.json` | 配置文件路径 |
| `-password` | `""` | 管理面板密码；留空则不启用认证 |
| `-debug` | `false` | 打印详细请求 / 响应日志（含完整提示词，注意保密） |

## API 端点

配置客户端 API 密钥后，`/v1/*` 请求须携带 `Authorization: Bearer <key>` 或 `x-api-key: <key>`。`/health`、`/login` 和 `/logout` 不校验客户端 API 密钥。

| 路径 | 方法 | 说明 |
|------|------|------|
| `/v1/chat/completions` | POST | OpenAI Chat 接口 |
| `/v1/messages` | POST | Anthropic Messages 接口 |
| `/v1/responses` | POST | OpenAI Responses 接口 |
| `/v1/images/generations` | POST | 图片生成，转发到 OpenAI 兼容上游的 `/images/generations` |
| `/v1/images/edits` | POST | 图片编辑（multipart），转发到上游 `/images/edits` |
| `/v1/models` | GET | 列出可用模型（只列别名，不暴露上游 `custom_models`） |
| `/health` | GET | 健康检查。返回 JSON：`status`、`all_upstreams_reachable`、各上游的 TCP 可达性（结果缓存 30 秒） |
| `/login`、`/logout` | GET/POST、POST | 管理面板登录 / 退出 |

图片接口只支持 `api_type` 为 `openai` 的上游；Anthropic / Responses 型上游没有标准图片端点。图片请求按次数统计，不计 token。

设置 `-password` 后，管理接口使用管理面板的登录会话鉴权。

| 路径 | 方法 | 说明 |
|------|------|------|
| `/api/config` | GET/POST | 读取 / 更新配置 |
| `/api/stats` | GET/DELETE | 查看 / 清空统计 |
| `/api/session` | GET/POST | GET 只检查登录状态（204 有效，401 且 `X-LLM2API-Session: invalid` 表示失效），POST 记录页面操作并续期 |
| `/api/events` | GET | SSE 实时订阅。连接时发送 `requests` 和 `stats` 的完整快照，之后按变化推送 |
| `/api/reload` | POST | 从 `-config` 指定的文件重新读取并应用配置。读取或解析失败时返回 500，继续使用当前配置 |
| `/api/upstream/models` | GET/POST | GET 通过 `name` 查询已保存的上游并实时拉取模型。POST 可提交表单中的草稿配置进行拉取 |
| `/api/upstream/test` | POST | 用草稿配置探测一次模型调用，返回 Key 状态、延迟、首字时间；不保存配置、不计入统计 |

## 配置文件

启动时仅在配置文件不存在时创建默认配置。已有文件读取或解析失败时，网关会停止启动并保留原文件。手动编辑后，点击管理面板的「刷新配置」从磁盘重载。重载失败时继续使用当前内存中的配置。

`config.json` 结构：

```json
{
  "client_keys": [
    {
      "name": "我的电脑",
      "key": "sk-xxxx"
    }
  ],
  "model_alias": {
    "claude-sonnet": {
      "target_model": "z-ai/glm-5.2",
      "upstream": "nvidia",
      "socks5_proxy": "127.0.0.1:1080"
    }
  },
  "reasoning_effort_map": {
    "low": "high",
    "medium": "high",
    "xhigh": "max"
  },
  "socks5_proxies": [
    {
      "addr": "127.0.0.1:1080",
      "username": "",
      "password": "",
      "name": "proxy-1"
    }
  ],
  "upstreams": {
    "nvidia": {
      "base_url": "https://integrate.api.nvidia.com/v1",
      "api_key": "nvapi-xxx",
      "api_type": "openai",
      "custom_models": ["z-ai/glm-5.2"]
    },
    "claude": {
      "base_url": "https://api.anthropic.com/v1",
      "api_key": "sk-ant-xxx",
      "api_type": "anthropic",
      "custom_models": ["claude-sonnet-4-5"],
      "key_mode": "failover",
      "disable_anthropic_auto_cache": false
    },
    "responses-main": {
      "base_url": "https://example.com/v1",
      "api_key": "sk-xxx",
      "api_type": "openai-responses",
      "responses_reasoning_format": "",
      "custom_models": ["example-model"]
    }
  }
}
```

### 字段说明

- **`model_alias`**：`key` 是客户端请求的模型名；`target_model` 是上游实际模型名；`upstream` 指定路由到哪个上游（没有"默认上游"，必须显式指定）；`socks5_proxy` 引用 `socks5_proxies` 中的代理，留空直连
- **`client_keys`**：客户端访问密钥列表，每项包含 `name`（名称，用于后台展示和日志）与 `key`（密钥值）。列表为空或省略时 `/v1/*` 开放访问；非空时所有 `/v1/*` 请求（含 `/v1/models`）都必须携带匹配的密钥，否则返回 401
- **`reasoning_effort_map`**：把上游不支持的 effort 级别映射到可用级别，未配置的值保持原样
- **`socks5_proxies`**：SOCKS5 代理列表。同一地址可配多条，用用户名区分（引用写成 `用户名@地址:端口`）
- **`upstreams`**：每个键是上游名称
  - `base_url`：上游 API 根地址
  - `api_key`：每行一个，可配多个，轮询分发
  - `api_type`：`openai`、`anthropic` 或 `openai-responses`，默认 `openai`
  - `custom_models` 是该上游在模型映射中的模型来源。通过管理面板保存时，每个上游至少要配置一个模型。
  - `key_mode`：多 Key 使用模式。留空或 `round_robin` 为顺序循环（每个请求用下一把）；`failover` 为故障后切换（固定用当前 Key，只有它失败才换）
  - `responses_reasoning_format`：仅 Responses 上游。空值用标准 `reasoning.effort`，`legacy_reasoning_effort` 用兼容字段 `reasoning_effort`
  - `disable_anthropic_auto_cache`：仅 Anthropic 上游。默认 `false`，即启用自动缓存；设为 `true` 关闭，见下文

保存时后端会校验别名引用的上游 / 代理是否存在，孤儿引用返回 400。

### 客户端 API 密钥

管理面板"API 密钥"分区支持：

- **生成密钥**：自动生成 `sk-` + 48 位十六进制随机密钥，填写名称后保存即可
- **添加自定义密钥**：名称和密钥都手动填写
- 每行可复制、重新生成、删除；名称与密钥都必填且不能重复

设置任意密钥后，所有 `/v1/*` 接口都必须携带有效密钥：

```bash
# OpenAI 客户端 / Codex
curl -H "Authorization: Bearer sk-xxxx" http://localhost:8000/v1/chat/completions ...

# Anthropic 客户端（Claude Code 等）
curl -H "x-api-key: sk-xxxx" http://localhost:8000/v1/messages ...
```

未携带或密钥不匹配返回 401（`/v1/messages` 返回 Anthropic 格式错误体，其余返回 OpenAI 格式）；请求日志会带上 `client_key=名称(掩码)`，例如 `client_key=我的电脑(sk-xxx…abcd)`，被拒绝的请求会记录 `[client auth]` 日志。删除全部密钥后恢复开放访问。

### API Key 多 Key 轮询

`api_key` 支持多行写入多个 Key。用 `key_mode` 选择使用方式：

| 模式 | 行为 |
|---|---|
| 顺序循环（默认，`round_robin`） | 每个请求按顺序用下一把 Key，分摊额度 |
| 故障后切换（`failover`） | 每个实际模型固定使用当前 Key，遇到故障或冷却时切到另一把可用 Key |

两种模式下的失败处理：

- **401**：该 Key 被视为失效，从轮询中剔除（配置保存 / 重载时恢复）；全部失效后向下游返回 401，且不再请求上游
- **402**：不剔除 Key（余额可能恢复），本轮请求内换一把没试过的 Key 立即重试；所有 Key 都 402 才返回 402。每把 Key 每个请求只试一次，不会无限重试
- **429** 按上游名称、Base URL、实际模型和 Key 分别记录冷却截止时间。优先使用上游 `Retry-After`（整秒或 HTTP 日期），缺失或无效时按 Key 指数退避（1s → 2s → 4s … 30s 封顶）。同一上游的多个别名指向同一实际模型时，共用对应 Key 的冷却记录。
- **500 / 502 / 503 / 504**：有多把 Key 时尝试下一把可用 Key，只有一把时按原有指数退避重试。

业务请求遇到 429 时，网关立即尝试其他未冷却的 Key。如果全部冷却，就等最早恢复的 Key 再发请求。等待时保持连接挂起，不向客户端发送 429，也不写入流式数据。客户端取消时停止等待，配置更新时重新解析别名。冷却记录保存在进程内，重启后清空。管理面板的连通性测试与模型列表拉取保留独立的超时和错误反馈。

### 按模型选择 SOCKS5 出口

- `socks5_proxy` 为空时直连；每个别名可选不同出口
- Chat、Anthropic、Responses 的流式和非流式请求都走对应出口
- 代理删除后引用失效：前端显示"（已失效）"，保存时后端校验并返回 400
- 不提供全局启用、轮询或收到 429 后自动切换出口的功能

### Reasoning 参数

当前请求的 `thinking` 和 `reasoning_effort` 独立转发给上游，只经 `reasoning_effort_map` 做取值映射。历史 assistant 消息里非空的 `reasoning_content` 会原样回传给 Chat 上游；空值不发送。

## 协议转换矩阵

| 下游 \ 上游 | OpenAI Chat | Anthropic Messages | Responses API |
|-------------|:-----------:|:-----------------:|:-------------:|
| **OpenAI Chat** | 直通 | 格式转换 | 格式转换 |
| **Anthropic** | 格式转换 | 直通 | 格式转换 |
| **Responses** | 格式转换 | 格式转换 | 直通 |

直通时请求体只替换 `model` 字段，转换开销最低。

## Anthropic 自动 Prompt Caching

Anthropic 的缓存要求在 `system`、`tools`、`messages` 的 content block 上放块级 `cache_control` 断点（最多 4 个）。顶层的 `cache_control` 不是合法字段，会被静默丢弃。OpenAI 和 Responses 客户端不会打断点，不处理就永远不会命中缓存。

上游是 Anthropic 时，网关在请求里没有任何断点的前提下，自动放 3 个：

1. `tools` 末尾
2. `system` 末尾
3. 最后一条 message 的末尾块

客户端自带断点（如 Claude Code）时原样透传，不再注入。对这个上游设置 `disable_anthropic_auto_cache: true`（管理面板里的"关闭 Anthropic 自动 Prompt Caching"）可整体关闭。

统计口径：Anthropic 的 `input_tokens + cache_creation_input_tokens + cache_read_input_tokens` 合并为 OpenAI 的 `prompt_tokens`；`cache_read_input_tokens` 对应 `prompt_tokens_details.cached_tokens`。

## Codex 兼容（Responses Lite）

Codex 的新模型（如 `gpt-5.6-*`、`gpt-6.2-*`）使用 Responses Lite 形态：请求没有顶层 `tools`，工具目录放在 `input` 的 `additional_tools` 项里，并带 `x-openai-internal-codex-responses-lite: true`。网关对上游是 Chat 协议的情况做了这些处理：

- **恢复工具目录**：按顺序扫描整个 `input`，同名工具以最新定义为准，识别 developer 消息里的"工具不再可用 / 命名空间不再可用"通知。顶层 `tools` 与 `additional_tools` 同时存在时合并
- **`custom` 工具**（如 Codex 的 `exec`）：编码成只有一个必填字符串参数 `input` 的 function，grammar 以文字追加到描述里。模型调用后，网关还原成 `custom_tool_call`，`input` 是裸字符串，并发出 `response.custom_tool_call_input.delta / done` 事件
- **命名空间**：默认命名空间 `functions` 不加前缀（上游看到 `exec`），其它命名空间用 `命名空间__工具名`，响应里还原
- **历史**：`custom_tool_call` 与 `custom_tool_call_output` 转成 Chat 的 `tool_calls` 与 `tool` 消息
- **不可表达的工具**（如 `tool_search`、`web_search`）：Chat 上游无法执行，直接丢弃

目录靠请求里的历史恢复，网关不保存会话状态。如果 Codex 压缩上下文时丢掉了早期的 `additional_tools`，工具会随之丢失。

## 管理面板

页面分为统计、上游配置、模型映射、API 密钥和代理出口。底部常驻的「保存全部」统一提交各分区的配置，旁边显示未保存状态。「刷新配置」会从磁盘重载，编辑中的内容请先保存。

### 登录与会话

- **每个浏览器会话独立计时。** 打开管理页、调用配置等管理接口，或在页面内点击、输入和滚动时续期。页面内操作每分钟最多上报一次。SSE 订阅、自动重连、心跳和下游模型请求均不续期。
- **连续 7 天无活动后立即失效。** 过期记录留在内存中，直到下一次登录成功时统一清理。清理会保留其他有效会话，点击「退出」会立即撤销当前会话。
- **会话仅保存在网关进程内存中。** 浏览器保留 Cookie 且进程未重启时，关掉浏览器再打开仍可继续使用未过期的会话。重启进程后需要重新登录。同一主机上的不同端口使用不同的管理 Cookie 名称。
- **旧会话文件可以删除。** 当前版本不创建、读取、更新或自动删除旧版的 `config.json.sessions.json`（或自定义配置路径对应的 `.sessions.json` 文件）。网关仍将配置保存到配置文件，将用量统计保存到 `stats.json`。

### 实时状态与操作提示

- **正在处理的请求**：实时显示模型别名、实际模型、来源 IP、客户端密钥名称、接口、上游、处理状态和耗时。429 冷却期间显示倒计时，请求结束或取消后移除。只显示当前请求，列表不落盘。
- **Token 统计**：显示今日及昨日明细、最近 7 天汇总。通过同一条 SSE 连接接收更新，支持跨标签页同步清空，无固定轮询。
- **实时连接**通过 `EventSource` 订阅 `/api/events`，重连后获取最新快照。网关每 15 秒发送心跳。旧连接结束时，页面使用当前 Cookie 复核登录状态。网络中断会尝试恢复连接，网关确认当前会话无效后才返回登录页。经反向代理访问时，该路径需要允许流式传输。
- **操作通知**显示在页面左上角。保存、刷新和拉取模型等操作的结果会以绿色或红色通知显示。清空统计以及有未保存修改时主动退出，会打开页内确认框。刷新或关闭标签页时，未保存提醒仍由浏览器显示。

### 上游、模型与代理

- **上游配置**：可折叠卡片增删改上游，折叠摘要显示名称、协议、Base URL、Key 数和模型数；可设置 Key 使用模式（顺序循环 / 故障后切换）
- **模型测试**：单个模型测试；"批量测试模型"勾选多个模型后并发测试，显示可用性和响应速度，并发数等于勾选数量，再次点击按钮收起
- **Key 验证**通过「验证全部 Key」检查有效、无效或受限状态，最多同时发送 3 个请求。可按错误类型删除 Key，点击「保存全部」后生效。
- **模型映射**：配置别名路由、跨上游、代理出口；表格在窄屏下可横向滚动
- **API 密钥**：生成或自定义客户端密钥（带名称），支持复制、重新生成、删除；保存后立即生效，日志按密钥名称标识使用者
- **SOCKS5 代理**：增删代理条目；"测试全部出口"并发测试所有出口的连通性，也可单个测试
- **推理力度映射**：位于模型映射底部的折叠高级设置
- **完全自托管**：HTML / CSS / JS 都内嵌在 `main.go` 里，不引用外部 CDN、字体或图标，内网可用；支持浅色 / 深色主题

## 目录结构

```
llm2api/
├── main.go      # 业务逻辑和内嵌管理面板
└── README.md
```

## 注意事项

- 默认 `api_type` 为 `openai`，上游是 Anthropic 或 Responses 时请对应填写
- 未配置客户端 API 密钥时网关不校验 API Key；配置后 `/v1/*` 必须携带有效密钥，对外暴露时仍建议在前面加反向代理保护
- 管理面板 `-password` 默认为空（不启用认证），请仅在可信网络使用
- `-debug` 日志含完整提示词和对话内容，用完请清理
- Anthropic 直通模式下，系统消息中的 `x-anthropic-billing-header` 会被自动清洗
- 流式请求会自动注入 `stream_options.include_usage: true`，保证 token 统计准确
- 网关不会把客户端的 `Accept-Encoding` 转给上游，由 Go 自行协商并自动解压。否则 Codex 带的 `zstd,gzip` 会让会压缩流的上游（如 DeepSeek 官方）返回压缩字节，网关读不到任何 SSE 行，Codex 收到空的 `response.incomplete`（`stream_ended_early`）
- 流式请求在把数据交给下游之前会先等第一个有效 `data:` 行：上游 60 秒无首字、或 200 后直接关闭、或返回的不是 SSE（例如 JSON 错误体）时，网关会断开并重试一次；仍失败则返回明确的错误，而不是空的 `response.incomplete`
- 每次重试前会重新读取别名配置：重试期间在管理面板切换了别名对应的模型 / 上游 / 代理，下一次重试立即使用新目标；如果别名被删除，立即向客户端返回 400（`model not found; only configured aliases are accepted`），不再继续重试
- 所有上游 Key 都被拒绝时，下游收到的错误体会写明原因（`all upstream api keys were rejected` / `insufficient balance or quota`），不是泛化的 `upstream error`
- `prompt_cache_key` 原样转给 Chat 上游，便于上游做缓存路由
- JSON 接口（`/v1/chat/completions`、`/v1/messages`、`/v1/responses`）与图片编辑的请求体上限为 100 MB；超限返回 413，错误体带实际大小和上限
- 管理面板"获取模型列表"对上游 `/models` 的请求最多等 10 秒（多 Key 轮换共用这个预算），超时直接报错，不会一直卡住
- Token 统计写盘采用临时文件 + 改名，并在后台合并写入，避免并发写坏 `stats.json`
- 所有别名必须显式指定上游；客户端只能用已配置的别名调 `/v1/*`
