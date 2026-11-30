"""
Step 4 —— 从 localhost 抓取「阅读器签名 URL」并下载全文 Markdown。

背景：
    知识库若被设为「可查看、不可导出」，get_media / get_knowledge 只会返回
    300 字摘要或「请升级最新版本」。全文由应用内的 markdown 查看器加载，
    其 URL 形如：
        chrome-extension://<markdown查看器>/markdown.html?originUrl=<签名COS地址>
    签名有效期约 12 小时，可在 Sessions/Tabs 快照里捞到，或实时监听。

用法：
    python export_docs.py capture <输出目录>    # 从会话快照提取已有签名 URL
    python export_docs.py watch   <输出目录>    # 持续轮询快照，捕获新出现的文档
"""
import sys, os, re, json, glob, time, urllib.parse, urllib.request, urllib.error

SESS_DIR = os.environ.get('IMA_SESSIONS_DIR') or os.path.join(
    os.environ.get('LOCALAPPDATA', ''), 'ima.copilot', 'User Data', 'Default', 'Sessions')
VIEWER_RE = re.compile(rb'chrome-extension://[a-z]+/markdown\.html\?originUrl=([^\x00-\x20"\']{20,2000})')
MEDIA_RE = re.compile(r'media_id=([^&]+)')
TITLE_RE = re.compile(r'media_title=([^&]+)')
UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/150.0.0.0 Safari/537.36'}


def collect_urls(filter_media_id=None):
    urls = []
    for f in glob.glob(os.path.join(SESS_DIR, '*')):
        try:
            data = open(f, 'rb').read()
        except Exception:
            continue
        for m in VIEWER_RE.finditer(data):
            u = urllib.parse.unquote(m.group(1).decode('utf8', 'ignore'))
            if filter_media_id:
                mm = MEDIA_RE.search(u)
                if not mm or mm.group(1) != filter_media_id:
                    continue
            if u not in urls:
                urls.append(u)
    return urls


def safe(name):
    return re.sub(r'[/\\:*?"<>|]', '_', name)[:120]


def download(url, outdir):
    title = TITLE_RE.search(url)
    name = urllib.parse.unquote(title.group(1)) if title else 'doc'
    mid = MEDIA_RE.search(url)
    fn = os.path.join(outdir, safe(name))
    if not fn.endswith('.md'):
        fn += '.md'
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=25) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        return False, f'HTTP {e.code}'
    except Exception as e:
        return False, type(e).__name__
    if len(body) < 100:
        return False, 'too small'
    open(fn, 'wb').write(body)
    return True, f'{len(body)} bytes'


def main():
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(1)
    mode, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)

    if mode == 'capture':
        urls = collect_urls()
        print(f'找到 {len(urls)} 个签名 URL')
        ok = 0
        for u in urls:
            good, info = download(u, outdir)
            print(('  OK  ' if good else '  FAIL') , info, u[:90])
            ok += good
        print(f'成功 {ok}/{len(urls)}')

    elif mode == 'watch':
        seen, idle = set(), 0
        print('监听中（Ctrl+C 停止）...')
        try:
            while True:
                urls = collect_urls()
                new = [u for u in urls if u not in seen]
                if new:
                    idle = 0
                    for u in new:
                        seen.add(u)
                        good, info = download(u, outdir)
                        print(('  OK  ' if good else '  FAIL'), info, u[:90])
                else:
                    idle += 1
                time.sleep(3)
        except KeyboardInterrupt:
            print(f'\n共捕获 {len(seen)} 个')


if __name__ == '__main__':
    main()
