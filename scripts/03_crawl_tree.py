"""
Step 3 —— 递归抓取知识库目录树 + 文档清单。

用法：
    python crawl_tree.py <knowledgeBaseId> [输出目录]

KnowledgeBaseId 获取方式：
    get_knowledge_list 的第一层响应里，current_path[0].folder_id 即 KB ID
    （形如 16 位纯数字，从 get_knowledge_list 的 current_path[0].folder_id 取）

关键约束（实测）：
    - limit 上限 50，超过报 code:51
    - 子目录必须带 folderId，根目录不能带
"""
import sys, os, json, time
from ima_collect import api as A

LIMIT = 50


def list_folder(kb, folder_id=''):
    items, cursor, page = [], '', 0
    while True:
        body = {'knowledgeBaseId': kb, 'limit': LIMIT, 'cursor': cursor}
        if folder_id:
            body['folderId'] = folder_id
        st, r = A.post('knowledge_tab_reader/get_knowledge_list', body)
        if r.get('code') != 0:
            print(f'    [warn] folder={folder_id} code={r.get("code")} {r.get("msg")}')
            break
        items.extend(r.get('knowledge_list') or [])
        if r.get('is_end', True):
            break
        cursor = r.get('next_cursor', '')
        page += 1
        if page > 200:
            print('    [warn] 分页超过 200，强制停止'); break
        time.sleep(0.25)
    return items


def walk(kb, folder_id, name, depth=0):
    items = list_folder(kb, folder_id if depth else '')
    print('  ' * depth + f'[{name}] {len(items)}')
    node = {'folder_id': folder_id, 'name': name, 'items': []}
    for it in items:
        finfo = it.get('folder_info') or {}
        is_folder = it.get('media_type') == 99 or str(it.get('media_id', '')).startswith('folder_')
        if is_folder:
            sub = finfo.get('folder_id') or it.get('media_id')
            node['items'].append(walk(kb, sub, finfo.get('name') or it.get('name') or '', depth + 1))
        else:
            node['items'].append({'media': it})
    return node


def flatten(tree):
    rows = []

    def rec(n, path):
        for it in n['items']:
            if 'items' in it:
                rec(it, path + [it['name']])
            else:
                m = it['media']
                rows.append({
                    'path': '/'.join(path),
                    'title': m.get('title') or m.get('name') or '',
                    'media_id': m.get('media_id', ''),
                    'media_type': m.get('media_type'),
                    'file_size': m.get('file_size'),
                    'md5': m.get('md5_sum', ''),
                    'raw_file_url': m.get('raw_file_url', ''),
                    'parsed_file_url': m.get('parsed_file_url', ''),
                    'abstract': m.get('abstract', ''),
                    'update_time': m.get('update_time'),
                })

    rec(tree, [])
    return rows


def main():
    kb = sys.argv[1]
    outdir = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(HERE := os.path.abspath(__file__)), 'out')
    os.makedirs(outdir, exist_ok=True)

    # 拿 KB 名称
    st, r = A.post('knowledge_tab_reader/get_knowledge_list',
                   {'knowledgeBaseId': kb, 'limit': 1, 'cursor': ''})
    name = (r.get('current_path') or [{}])[0].get('name', kb)
    print(f'知识库: {name} ({kb})')

    tree = walk(kb, kb, name)
    json.dump(tree, open(os.path.join(outdir, 'tree.json'), 'w', encoding='utf8'),
              ensure_ascii=False, indent=1)

    rows = flatten(tree)
    import csv
    with open(os.path.join(outdir, 'manifest.csv'), 'w', encoding='utf-8-sig', newline='') as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    print(f'\n共 {len(rows)} 个文档，已写出 tree.json / manifest.csv 到 {outdir}')


if __name__ == '__main__':
    main()
