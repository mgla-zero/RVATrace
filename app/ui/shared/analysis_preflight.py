"""Read-only preflight and presentation helpers. No cache writers or external tools."""
from pathlib import Path
import json
from app.core.cache_engine import (find_headless, project_dir, ghidra_build_fingerprint,
                          sha256, resource_dir, PROJECT_NAME, INVENTORY_SCHEMA,
                          LEGACY_INVENTORY_SHA)
from app.ghidra.vt_cache import cache_paths, VT_CACHE_SCHEMA
from app.ghidra.vt_bridge import md5_file
from app.core.reference_audit import parse_reference
from app.core.pe_validation import read_pe_architecture, architecture_warnings
from app.ghidra.auto_bsim import _key, SCHEMA, DB_TEMPLATE, find_bsim


def path_issues(ctx, base):
    problems=[]
    for key, label, suffixes in [('known','Известная DLL',('.dll','.exe')),
         ('target','Новая DLL',('.dll','.exe')),('toml','Эталонный TOML',('.toml',)),
         ('interface_toml','Интерфейсный TOML',('.toml',)),('hints','Подсказки',('.json',)),
         ('vt','VT CSV',('.csv',)),('db','BSim DB',('.db',)),('json','BSim JSON',('.json',))]:
        raw=str(ctx.get(key,'')).strip()
        if not raw and key not in ('known','target','toml'):continue
        if not raw:problems.append(label+': не указан файл');continue
        p=Path(raw).expanduser()
        if not p.is_file() or p.suffix.lower() not in suffixes:problems.append(label+': файл не найден или неверный формат')
    architectures = {}
    for key,label in (('known','Известная DLL'),('target','Новая DLL')):
        raw = str(ctx.get(key,'')).strip()
        if not raw or any(issue.startswith(label+':') for issue in problems):
            continue
        try:
            architectures[key] = read_pe_architecture(Path(raw).expanduser())
        except (OSError, ValueError) as exc:
            problems.append(label+': '+str(exc))
    if len(architectures) == 2:
        problems.extend(architecture_warnings(architectures['known'], architectures['target'],
            bool(ctx.get('interface_toml'))))
    try:
        if not str(ctx.get('ghidra','')).strip():raise ValueError('empty')
        find_headless(ctx['ghidra'])
    except (OSError,ValueError):problems.append('Ghidra: не найден analyzeHeadless')
    if ctx.get('auto_bsim') and not (ctx.get('json') or ctx.get('db')):
        try:find_bsim(ctx['ghidra'])
        except (OSError,ValueError):problems.append('BSim: не найден инструмент (необязательный этап)')
    for raw,label in [(base,'Папка результатов'),(ctx.get('cache'),'Кэш')]:
        if not raw:
            if label=='Папка результатов':problems.append(label+': не указана')
        elif Path(raw).expanduser().exists() and not Path(raw).expanduser().is_dir():problems.append(label+': путь ведёт к файлу')
    return problems


def _meta(path):
    return json.loads(path.read_text(encoding='utf-8'))


def _verified(payload, manifest, expected, hash_key):
    if not payload.exists() and not manifest.exists():return 'нет'
    if not payload.is_file() or not manifest.is_file():return 'неполный'
    try:
        m=_meta(manifest)
        if any(m.get(k)!=v for k,v in expected.items()):return 'несовместим'
        return 'проверен' if m.get(hash_key)==sha256(payload) else 'хеш не совпал'
    except (OSError,ValueError,TypeError,AttributeError):return 'ошибка чтения'


def inspect_cache(ctx):
    """Hash-bound read-only preview; actual analysis still validates payloads and locks."""
    home=ctx['ghidra']; cache=Path(ctx['cache']).expanduser().resolve()
    known,target=[Path(ctx[k]).expanduser().resolve() for k in ('known','target')]
    kh,th=sha256(known),sha256(target);build=ghidra_build_fingerprint(home)
    exporter=sha256(resource_dir()/'ExportFunctionInventory.java')
    lines=[];names={}
    for role,path,digest in [('Известная',known,kh),('Новая',target,th)]:
        try:
            folder=project_dir(home,digest,cache)
        except RuntimeError as exc:
            lines.append(role+': '+str(exc));continue
        marker=folder/'analysis_ok.json'
        gpr,rep=folder/(PROJECT_NAME+'.gpr'),folder/(PROJECT_NAME+'.rep')
        if any((folder/n).exists() for n in ('analysis.lock','inventory.lock',PROJECT_NAME+'.lock',PROJECT_NAME+'.lock~')):
            lines.append(role+': кэш занят/оставлена блокировка');continue
        project='нет';inv='нет'
        if any(p.exists() for p in (gpr,rep,marker)):
            project='неполный/несовместимый'
            try:
                from app.core.cache_engine import project_metadata
                m=project_metadata(folder,digest,build)
                if m:
                    project='метаданные совпадают' if m.get('ghidra_build_fingerprint') else 'старый, версия не подтверждена'
                    names[digest]=m.get('dll_name') or path.name
            except (OSError,ValueError,AttributeError):pass
        if digest in names:
            for script in (exporter, LEGACY_INVENTORY_SHA):
                stem=folder/'function_inventories'/('inventory_'+script[:16])
                inv=_verified(Path(str(stem)+'.jsonl'),Path(str(stem)+'.meta.json'),
                    {'complete':True,'inventory_schema':INVENTORY_SCHEMA,'source_binary_sha256':digest,'exporter_sha256':script,'ghidra_build_fingerprint':build},'inventory_sha256')
                if inv!='нет':break
        lines.append(f'{role}: Ghidra — {project}; инвентаризация — {inv}')
    if ctx.get('vt'):lines.append('VT: указан внешний CSV (проверяется при анализе)')
    elif not ctx.get('auto_vt'):lines.append('VT: отключён')
    else:
        script=sha256(resource_dir()/'ExportVersionTrackingReview.java')
        _,payload,meta=cache_paths(cache,kh,th,script,build)
        status=_verified(payload,meta,dict(complete=True,cache_schema=VT_CACHE_SCHEMA,known_sha256=kh,target_sha256=th,script_sha256=script,ghidra_build_fingerprint=build,source_md5=md5_file(known),target_md5=md5_file(target)),'vt_csv_sha256')
        lines.append('VT: '+status)
    if ctx.get('json') or ctx.get('db'):lines.append('BSim: указаны внешние данные (проверяются при анализе)')
    elif not ctx.get('auto_bsim'):lines.append('BSim: отключён')
    else:
        kmd,tmd=md5_file(known),md5_file(target)
        expected=dict(schema=SCHEMA,target_sha256=th,target_md5=tmd,ghidra_build=build,config_template=DB_TEMPLATE,target_project_name=names.get(th,target.name),db_tool='bsim-v1')
        dbroot=cache/'bsim_databases'/th/('db_'+_key(expected));db=dbroot/'target_functions.mv.db';dm=dbroot/'target_functions.meta.json'
        status=_verified(db,dm,dict(expected,complete=True),'db_sha256')
        qstatus='нет'
        try:
            dbhash=_meta(dm)['db_sha256']
            q=dict(schema=SCHEMA,known_sha256=kh,target_sha256=th,known_md5=kmd,target_md5=tmd,ghidra_build=build,db_sha256=dbhash,script_sha256=sha256(resource_dir()/'QueryBSimSelected.py'),selected_rvas=sorted({int(r['old_rva']) for r in parse_reference(ctx['toml'])}),similarity=0.7,max_results=32)
            key=_key(q);folder=cache/'bsim_queries'/(kh[:16]+'__'+th[:16])/('query_'+key);stem=folder/('bsim_'+kh[:12]+'__'+th[:12]+'__'+key)
            qstatus=_verified(Path(str(stem)+'.json'),Path(str(stem)+'.meta.json'),dict(q,complete=True),'result_sha256')
        except (OSError,ValueError,KeyError,TypeError,AttributeError):pass
        lines.append(f'BSim: база — {status}; запрос — {qstatus}')
        if status=='хеш не совпал' and qstatus=='проверен':lines.append('BSim: возможна штатная загрузка проверенного JSON без старой H2-базы')
    return '\n'.join(lines)


def drop_path(paths):
    if len(paths)!=1:raise ValueError('Перетащи один DLL/EXE в нужное поле.')
    p=Path(paths[0]).expanduser()
    if not p.is_file() or p.suffix.lower() not in ('.dll','.exe'):raise ValueError('Нужен существующий DLL/EXE.')
    return str(p)
