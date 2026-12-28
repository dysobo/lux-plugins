# 影巢（RE0 / HDHive）七渠道与嵌入面板说明（v0.4.0）

Hexgate 影巢源插件（`sources/hdhive`）已从单一的 Symedia 代理升级为支持 **RE0 全部 7 条 OAuth 中转渠道**，
单实例可在「编辑资源源」抽屉内自由切换渠道并完成一键授权，同时 100% 向下兼容已有 Symedia 实例配置。

---

## 一、7 条接入渠道总览

| 渠道值 (`channel`) | 简码 | 名称 | 默认中转地址 | 授权方式 | 分享实时询价 (`/shares/{slug}`) | 周免/VIP 权益接口 | 撤销授权 |
|---|---|---|---|---|---|---|---|
| `symedia`（默认） | `s` | Symedia 代理 | `https://hdhive.symedia.top` | 浏览器回调 (`/:session_id`) + HKDF/HMAC 会话 | 支持 | `weekly-free-quota` | — |
| `nextemby` | `n` | NextEmby 中转 | `https://hdhive.nextemby.com` | 浏览器回调 (`/:session_id`) 直返 Token | 支持 | `weekly-free-quota` | 支持 |
| `embypulse` | `p` | EmbyPulse 中转 | `https://hdhive-api.802313.xyz` | 浏览器回调（固定路径）+ 授权码换票 + 401 单飞刷新 | 支持 | `weekly-free-quota` | — |
| `tgto123` | `t` | TGTO123 中转 | `https://re0.tgtodrive.top` | **免回调轮询**（0 次 HTTP 发起 + `/api/token/status`） | 支持 | — | — |
| `embytoolkit` | `e` | EmbyToolkit 中转 | `https://hdhive.55565576.xyz` | **免回调轮询**（自动注册实例 + `/api/hdhive/status`） | — | `vip/entitlements` | 支持 |
| `onestrm` | `o` | OneStrm 中转 | `https://hdvide.onestrm.cn` | 回跳触发同步 + 轮询兜底（全 POST HMAC 签名） | — | `vip/entitlements` | 支持 |
| `cms` | `c` | CMS 中转 | `https://authx.771885.xyz` | 浏览器回调（固定路径）+ 授权码换票（全 POST） | — | — | — |

---

## 二、统一回调路由与免回调渠道

Hexgate 服务端同时开放了两条 OAuth 回调路径：

- `GET /api/plugins/hdhive/oauth/callback/:session_id` — 供 `symedia` (`s`)、`nextemby` (`n`) 使用；
- `GET /api/plugins/hdhive/oauth/callback` — 供 `embypulse` (`p`，官方中转强校验该精确路径)、`cms` (`c`)、`onestrm` (`o`) 使用。

若部署在内网环境无法从外部浏览器回调本机：

- 推荐直接使用免回调渠道 **`tgto123` (`t`)** 或 **`embytoolkit` (`e`)**：浏览器完成授权后，弹窗会自动轮询并自动持久化凭据；
- 其他渠道也可在授权弹窗底部展开「手动粘贴回调链接」兜底完成授权。

---

## 三、权威询价与计费安全护栏

1. **解锁前权威询价**：在支持 `/shares/{slug}` 的 4 条渠道（`s` / `n` / `t` / `p`）上，真正调用 `/unlock` 前优先查询单条分享的最新价格（`actual_unlock_points`、`is_free_for_user`、`is_unlocked`），并配合新增 Action `quote_share` 支持手动预查价格。
2. **三态免费/周免判定（Fail-Closed）**：
   - 当 `is_free_for_user == false` 或 `actual_unlock_points > 0` 时，即使账号拥有 VIP 周免额度，也绝不会绕过付费检查或积分上限；
   - 自动解锁若价格未知/为负、或刷新 `/me` 积分失败，直接 fail-closed 拒绝扣分；
   - 严格校验 `auto_unlock_paid`、`max_unlock_cost_per_item`、`daily_point_budget`、`min_points_reserve`。
3. **解锁防重放与恢复表**：
   - 解锁请求对超时或 5xx **绝不盲目重试**，且受同 `slug` 串行互斥锁保护；
   - 若上游返回 200（可能已扣分）但响应未能提取出合法 115 / `ed2k` / `magnet` 链接，会将原始响应写入持久化恢复表 `unlock_recovery`，后续对同一 `slug` 的重试直接命中恢复记录而不会再次扣分。
4. **节流与冷却**：
   - 本地强制两次解锁至少间隔 **5 秒** 且默认不超过 **3 次/分钟**（可在高级参数调整 `max_unlocks_per_min`）；
   - 遇到上游 429 / 冷却响应时按 `Retry-After` / JSON / 文本提取冷却秒数并暂停发包，Token 渠道（`n`/`c`/`p`）采用单飞锁 + 本地持久化双重检查避免并发刷新导致 `refresh_token` 失效。

---

## 四、新增 / 更新的插件动作（Actions）

- `checkin`：调用当前渠道每日签到（NextEmby 固定发送空 body 普通签到；Symedia 映射为 `/api/v1/open/{uid}/checkin`）；
- `account_info`：查询账号积分、VIP/周免额度、当前渠道与本地解锁缓存统计；
- `quote_share`：对指定 `slug` 发起权威解锁前询价（不扣分；返回分辨率、体积、字幕、备注与实时价格，已解锁资源命中本地缓存）；
- `rss_feed`：拉取影巢官方公开 RSS（`site-most-unlocked` 站内最多解锁 / `site-recent-updated` 站内最近更新，支持 `website`、`media_type` 筛选与 5 分钟本地缓存）；
- `unlock_share`：按 `slug` 执行带单 slug 互斥锁、恢复表、防重放与本地缓存保护的解锁并返回网盘/离线链接；
- `relogin`：重置 Symedia 会话或刷新 Token 渠道令牌并重验账号；
- `revoke_auth`：在支持撤销的渠道（`n`/`e`/`o`）调用上游撤销接口并清理本地缓存凭据；
- `security_check`：探测当前渠道的连通性与授权状态。

---

## 五、嵌入式沙箱面板（v0.4.0 新增）

插件通过 `UIEntry` 与 `//go:embed ui/*` 提供单二进制内嵌沙箱面板「影巢榜单与权益」（与颠影插件同款交互）：

- **账号与周免权益看板**：展示当前渠道、VIP 到期时间、实时询价能力、积分余额、本周免费剩余额度、今日已耗积分与连续签到天数，支持一键签到与刷新；
- **官方公开 RSS 榜单**：支持切换「站内最多解锁」「站内最近更新」，按影视类型（全部 / 电影 / 剧集）、网盘来源（默认 115）与本地关键词过滤；
- **点选询价与解锁转存**：每条自带资源 `slug`，在支持 `/shares/{slug}` 的渠道（`s`/`n`/`t`/`p`）上支持实时询价查看价格与画质，付费或未知费用时弹出原生 `<dialog>` 二次确认后再解锁复制或一键转存至选定 115 存储。
