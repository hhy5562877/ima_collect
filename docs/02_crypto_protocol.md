# ima.copilot 加密通道协议笔记（`/cgi-bin/s/*`）

> 实测日期 2026-11-29；样本 HAR entry 43（`s/file_manager/get_media`）+ 本轮补测。
> 结论先行：**RSA-2048/OAEP(SHA-256) 包裹 16B AES key + AES-128-GCM**，`iv 12B | ct | tag 16B`，
> 响应同一把 key；`cm:2` 只是该 key 的 token 引用，不需要重新 RSA。

---

## 1. `x-ima-cm` 取值

| 值 | 模式 | 必带头 | 说明 |
|---|---|---|---|
| `1` | RSA 握手 | `x-ima-ckey` | 首次请求，客户端生成新 AES key，用服务端公钥包裹 |
| `2` | AES Token | `x-ima-ctk` | 后续请求，沿用同一 AES key；token 由服务端下发 |

服务端强制校验：`/cgi-bin/s/*` 路径不带 `x-ima-cm` 直接 `403 + 20004`。
RSA 模式带 `x-ima-ctk` 会被判非法（扩展 hooks 里明确 "RSA secure request must not carry x-ima-ctk"）。

## 2. `x-ima-ckey` / `x-ima-ctk`

- **`x-ima-ckey`**：`base64( RSA-OAEP-SHA256( 16 字节 AES key ) )`，固定 344 chars / 256 B。
  - 公钥内嵌在 `chrome.dll` 的 `ima_data_cipher.cc` 字符串表里（PEM，RSA-2048，e=65537）。
  - **不是** PKCS#1 v1.5、**不是** AES-256、**不是** OAEP-SHA1 —— 这三种实测全部 `20005`。
  - 实测通过的组合唯一：`key=16B`、`OAEP(SHA-256)`、`iv=12B`、`tag` 尾置。见 `kit/crack_ckey2.py`。
- **`x-ima-ctk`**：服务端签发的 77B 原始 token（base64 后 104 chars），与 `x-ima-ctk-expire`（unix 秒）配对。
  - token 不是 AES key 本身，也不可直接反推 key；它只是服务端侧对该会话 AES key 的引用。
  - `cm:2` 请求继续用**请求方自己持有的 AES key** 加密，服务端按 ctk 找回同一 key 解密。
  - 有效期约 2 小时（本次样本 1795967060 ≈ 2026-11-29T15:44:20Z；每次响应会续期新 ctk）。

## 3. 帧布局与加解密

```
请求 body = base64( iv[12] || AES-128-GCM(plaintext, key, iv) 的 ct || tag[16] )
响应 body = 同上，key 与本次请求相同
```

- 服务端每次响应重加密（nonce 轮换），因此**同 (ckey, body) 重放**拿到的密文与 HAR 不同，但用同一把 key 仍可解。
- 只用 `iv12+ct+tag` 能解；`iv16+ct+tag` 是错误切分（会切掉 ct 前 4 字节）。
- 明文是普通 JSON；`\u0026` 是 Go/JSON 转义，解析后即 `&`。

## 4. `Trpc-Func-Ret` 错误码

| 码 | HTTP | 触发条件 | 处置 |
|---|---|---|---|
| `20004` | 403 | 明文请求 / 缺 `x-ima-cm` / 头组合非法 | 补 `x-ima-cm` 并加密 body |
| `20005` | 403 | ckey 解不开（公钥/填充/AES key 长度不对）或 GCM tag 校验失败 | 换 OAEP-SHA256 + 16B key + iv12 |
| `20006` | 403 | `x-ima-ctk` 过期或非法 | 清空会话状态，重新走 `cm:1` 握手 |

扩展侧逻辑（`index-DP-9yAKb.js` 的 `CryptoKyHooks`）：收到这三种 ret 会 `clearCryptoSession()` 并抛错；
下一次请求自动重新 `encryptData`（即重新握手）。

## 5. 令牌缓存方式

- **客户端（扩展 + chrome.dll）**：`ImaDataCipher` 单例持有 `aes_key` / `token` / `token_expire`。
  - `Encrypt`：无 token 或 token 过期 → RSA 模式生成新 key；否则 Token 模式。
  - 响应 `afterResponse` hook 读到 `x-ima-ctk` + `x-ima-ctk-expire` → `setCryptoToken()`。
  - 状态只在进程内，不落盘；重启客户端即回到 `cm:1`。
- **脚本侧（kit/ima_crypto.py）**：`ImaCipher` 实例同样保存 `aes_key/token/token_expire`，
  `set_token()` 在每次响应后更新；`clear()` 用于 20006 后重握手。
- **批量任务建议**：一次 `cm:1` 握手后全走 `cm:2`，按响应头滚动续期，可连续跑上千条（本轮 1500 条实测零失败）。

## 6. 为什么 HAR 样本离线解不出

HAR 只有 `x-ima-ckey`（公钥加密后的 key）与响应密文，没有私钥，也没有明文 key。
`pow(ct, e, n)` 只能得到乱码（证明方向错误）。可行路径只有：自建 `cm:1` 握手（本轮采用）、
或进程内原生桥 `chrome.imaFrame.invokeWithCallback({action:"decryptData"})`。

## 7. 签名 URL 结构（解密产物）

`jump_url_info.url` 形如：

```
https://skb.ima.myqcloud.com/5/<bucket-prefix>/file_manager/<obj>.md
  ?media_id=...&media_title=<urlenc>&response-content-type=text%2Fmarkdown%3B+charset%3Dutf-8
  &sign=<40 hex>&t=<8 hex>
```

- `t` = 过期 unix 秒的小写十六进制（本轮实测 `t=6b0ce20a` → 2026-11-30T02:40:10Z，约 12 小时）。
- `sign` = 40 hex（SHA1 长度），服务端 COS 侧校验；用 `cos_cred.json` 的 secret_key 做常见拼接
  （`sk+path+t`、`sk+GET+path+t` 等）**均不匹配**，说明签名由服务端 STS/临时密钥体系生成，客户端无法自签。
- `jump_url_info.headers` 带 `X-IMA-Sign`（64 hex，疑似 HMAC-SHA256）与 `X-IMA-UID-SHA256`（账号绑定），
  仅作审计头，不参与 URL 校验。

## 8. 复现命令

```bash
cd _collect/kit
python decrypt_get_media.py            # 单条：握手 + 解密 + 提取 jump_url
python refresh_signed_urls.py a        # 全库：目录遍历 + 逐条解密 -> refresh_crawl.json
python refresh_signed_urls.py b        # 合并 -> signed_urls_refreshed.json
python live_session.py                 # 从进程内存捞活 token -> session.json
```

本轮全库实跑（2026-11-29T15:40Z 起）：627 个目录、**19014 条媒体**、
解密 **19014/19014 成功、0 失败**、0 次重握手、905s（12 线程，约 21 条/秒）。
另有 24 条首批超时，二次重试全部补齐（最终 fail=0）。

## 9. 票据续期（重要）

`ima_api.py` 的 600001 不等于只能重登。真接口：

```
POST /cgi-bin/auth_login/refresh
body: {"user_id": "<IMA-UID>", "refresh_token": "<IMA-REFRESH-TOKEN>"}
resp: {"code":0,"token":"<新 176 chars>","token_valid_time":"7200","user_id":"..."}
```

- 有效期 7200s；回包**不含新 refresh_token**（旧 refresh_token 长期可用）。
- 实现：`kit/refresh_token.py`（自动写回 session.json 并验证）。
- 启动时也可用 `live_session.py` 从进程内存/Extension Cookies 双向兜底。
- `IMA-TOKEN` 生命周期实测约 12h（03:17Z 签发 → 15:17Z 失效），所以批量任务应在 2h 内续期一次。

## 10. 产物索引

| 文件 | 内容 |
|---|---|
| `har_out/decrypted_media.json` | 单条明文样本（F06）+ jump_url_info 全量 |
| `har_out/refresh_crawl.json` | 全库遍历原始结果：folders 627 + medias 19014 + 每条解密后的 jump_url |
| `har_out/signed_urls_refreshed.json` | 合并产物：objects 37831 / items 37847（19 HAR / 19014 加密解密 / 18814 会话刷新），3 条微信公众号文章作为非 skb 排除 |
| `har_out/session_check.json` | 票据有效性三连测（列表/根目录/子目录均 code=0）+ 续期记录 |
| `har_out/media_enum.json` | 全量媒体清单（19014 条，含 md5_sum/raw_file_url/cover_urls） |
| `kit/session.json` | 活票据快照（进程内存 + auth_login/refresh 续期） |

## 9. 已知坑

- Extension Cookies sqlite mtime 可能停在旧日期，**磁盘 cookie 里的 IMA-TOKEN 已是死票**（code 600001）；
  活票在 `ima.copilot.exe` 主进程内存里（`IMA-TOKEN=` 明文，176 chars）。`live_session.py` 两条路都扫。
- Cookie 头实测容错：kit 默认的 `CLIENT-TYPE=1001 / WEB-VERSION=5.21.0 / TOKEN-TYPE=0` 配活 token 可正常返回；
  HAR 里的 `CLIENT-TYPE=256021 / WEB-VERSION=5.24.4 / TOKEN-TYPE=14` 同样可用。**唯一硬条件是 IMA-TOKEN 未过期**。
- `knowledge_list` 的 `md5_sum` 是**原始上传文件** md5，不等于 COS 侧对象 etag/正文 md5。
