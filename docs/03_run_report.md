# 全库落地报告（T3 + T4）

生成时间：2026-11-29T18:45Z
数据源：`signed_urls_refreshed.json`（objects 37831）+ `unsigned_signed.json`（306 条经加密通道换签的 tree-only 文档）

## 结果
- 落盘 38,131 个对象 / 7.03 GB，位于 `full/`，按 `folder_path` 还原 648 个目录
- `full.manifest.csv` 38,131 行（object_id / media_id / media_title / object_kind / folder_path / file_size / saved_path / http_status / bytes / failure_reason / t_expires_utc / url）
- 0 缺失、0 零字节、0 重复路径、0 魔数异常（PDF 全 `%PDF`，图全 JPEG/PNG/WebP，md 均可读）
- 知识库 tree：`kb_tree/tree.json` 655 文件夹 / 19,320 叶子；`kb_tree/manifest.csv` 19,320 行，与 `full/` 的 media_id 覆盖率 **19320/19320**
- 3 篇微信公众号文章（非 skb 对象）以 HTML 落地在 `full/_root/`

## 类型分布
md_fulltext 8396 · media(pdf/doc/docx/xls/txt) 10826 · image 18811 · wechat_html 98

## 备注
- 微信公众号类（media_type 6/9/5/13 共 204 篇）落地为 HTML/本地 md，非 COS 签名对象；已在 manifest 标 `wechat_html` / `no_extension_local_md`
- 长标题对象走 `full/_longpath/`，名为完整 object_id，避免 preview 与 PDF 同名互撞
- 签名 t 全部在 2026-11-30 04:0xZ 之后过期；静态文件已落盘，不再依赖签名
