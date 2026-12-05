# 密钥

一个部署依赖两项机密。请勿让它们出现在聊天记录、截图或 Shell 历史中。

## 主密钥

`OMCPA_MASTER_KEY` 加密 OMC 数据库中的凭据、采集载荷与备份。只生成一次（`openssl rand -hex 32`），与 `.env` 一同备份；数据写入后切勿更换，否则已存数据无法读取。备份如何保持可恢复，见[备份手册](../ops/sqlite-operations.md#4-omcpa_master_key-治理与版本升级安全门禁)。

## 轮换 CPA 管理密钥

CPA 管理密钥由部署环境变量统一拥有：它既保护控制台登录会话，也用于 OMC 管理客户端、用量采集和远程 MCP Bearer 鉴权。因此可视化配置页仅以只读方式展示该密钥，普通配置保存与备份恢复不会修改它。

需要轮换密钥时，请在同一维护窗口同步更新双方部署：

1. 备份 `.env` 与 OMC 数据目录；
2. 将 CPA 的管理密钥配置与 OMC 的 `OMCPA_CPA_MANAGEMENT_KEY` 同时更新为同一新值（使用 `compose.full.yml` 时只需更新 `CPA_MANAGEMENT_KEY`）；
3. 重新创建容器使新环境变量生效（`docker compose up -d --force-recreate cpa oh-my-cpa`，单纯 `restart` 不会加载新版 `.env`）；
4. 使用新密钥重新登录（旧密钥签发的会话会立即失效）。

## 为客户端密钥配置路由

在 **API 密钥** 页面打开对应密钥的 **连接路由**。选择 **指定连接**，再添加主用的 OAuth 或 API 连接。CPA 按选择顺序尝试这些连接，密钥仅能使用分配给它的连接。

需要借用 Claude OAuth 连接时，在 **共享 Claude 连接** 中添加目标连接，再设置两个窗口的保留额度。例如，在 5 小时窗口保留 50%，在每周窗口保留 75%。CPA 在使用共享连接前检查两个窗口，已发出的请求仍可能在下次观测前消耗额度。OMC 每五分钟刷新共享连接的额度，CPA 会跳过读数缺失、超过 15 分钟或已跨越重置时间的共享连接。

此功能需要支持客户端密钥路由的 CPA 分支。受限密钥支持标准 HTTP Chat Completions、Completions、Responses 和 Messages 接口及其流式响应，也支持 Responses WebSocket、`GET /v1/models` 和 Messages 的令牌计数接口。使用受限密钥期间请保留该 CPA 分支。轮换时，先创建替代密钥并配置路由，再交给客户端使用，最后撤销旧密钥。
