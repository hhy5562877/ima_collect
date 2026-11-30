"""只枚举全部媒体（不调加密接口），落 media_enum.json。"""
import json
import os
import sys
import time

from ima_collect import api as A
from ima_collect import refresh as R

from ima_collect.paths import MEDIA_ENUM as OUT
KB = R.KB


def main():
    t = time.time()
    if os.path.exists(OUT):
        d = json.load(open(OUT, encoding='utf8'))
        folders, medias = d['folders'], d['medias']
        print(f'复用已有枚举：folders={len(folders)} medias={len(medias)}', flush=True)
    else:
        folders = R.crawl_folders()
        print(f'folders={len(folders)} {round(time.time()-t,1)}s', flush=True)
        medias = []
        seen = set()
        all_dirs = [(KB, '根目录')] + [(f['folder_id'], f['path']) for f in folders]
        for n, (fid, path) in enumerate(all_dirs, 1):
            cursor = ''
            while True:
                body = {'sort_type': 9, 'need_default_cover': True, 'knowledge_base_id': KB,
                        'cursor': cursor, 'limit': 50, 'version': '', 'ext_info': {}}
                if fid != KB:
                    body['folder_id'] = fid
                st, d = A.post('knowledge_tab_reader/get_knowledge_list', body)
                if not d or d.get('code') != 0:
                    break
                for it in d.get('knowledge_list') or []:
                    mid = it.get('media_id') or ''
                    if not mid or it.get('media_type') == 99 or str(mid).startswith('folder_'):
                        continue
                    if mid in seen:
                        continue
                    seen.add(mid)
                    medias.append({
                        'media_id': mid, 'title': it.get('title') or '',
                        'media_type': it.get('media_type'),
                        'raw_file_url': it.get('raw_file_url') or '',
                        'cover_urls': it.get('cover_urls') or [],
                        'md5_sum': it.get('md5_sum') or '',
                        'parent_folder_id': it.get('parent_folder_id') or '',
                        'folder_path': path,
                        'file_size': it.get('file_size') or '',
                        'word_count': it.get('word_count') or 0,
                    })
                if d.get('is_end') or not d.get('next_cursor'):
                    break
                cursor = d['next_cursor']
            if n % 50 == 0:
                print(f'  dirs {n}/{len(all_dirs)} medias={len(medias)} '
                      f'{round(time.time()-t,1)}s', flush=True)
                json.dump({'folders': folders, 'medias': medias},
                          open(OUT + '.part', 'w', encoding='utf8'), ensure_ascii=False)
        json.dump({'folders': folders, 'medias': medias},
                  open(OUT, 'w', encoding='utf8'), ensure_ascii=False, indent=1)
    print(f'TOTAL medias={len(medias)} folders={len(folders)} '
          f'elapsed={round(time.time()-t,1)}s', flush=True)


if __name__ == '__main__':
    main()
