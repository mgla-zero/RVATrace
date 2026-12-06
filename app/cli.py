"""Headless command line for the same analysis operation as the desktop UI."""
import argparse
import json
import os
from pathlib import Path
import queue
import sys
import struct
from contextlib import redirect_stdout
from app.cli_events import EventWriter
from app.local_setup import bundled_ghidra, local_reference
from app.reports.result_storage import result_state, select_run

from app.version import APP_NAME, APP_VERSION
from app.core.pipeline_control import OPTIONS
from app.core.reference_audit import parse_reference
from app.core.pe_validation import PEImage, ARCHITECTURE_WARNING_PREFIX
from app.analysis.interface_toml import parse_template
from app.core.analyzer_app import load_location_hints
from app.ui.qt_backend import DEFAULTS, AnalysisOperation, prepare_request
from app.ui.shared.path_validation import resolve_path
from app.ui.qt_log_tools import important
from app.ui.shared.display_text import display_log
from app.cli_operations import add_parsers, export_results, cache_command, EXPORT_MODES, request_inputs

# Public argument names mapped to existing GUI-independent request fields.
PAIR_FIELDS = {'known': 'known', 'target': 'target', 'reference': 'toml',
               'interface_reference': 'interface_toml', 'hints': 'hints',
               'vt': 'vt', 'bsim_db': 'db', 'bsim_json': 'json'}
COMMON_FIELDS = ('ghidra', 'cache', 'output')
SLOT_PREFIXES = {'client': 'steamclient', 'ui': 'steamui'}

class ParameterError(ValueError):
    pass

class InputError(ValueError):
    pass


def pair_fields(command):
    if command == 'analyze':
        return dict(PAIR_FIELDS)
    return {prefix+'_'+k: slot+'.'+v for prefix, slot in SLOT_PREFIXES.items()
            for k, v in PAIR_FIELDS.items()}


class StrictParser(argparse.ArgumentParser):
    """Use exact long options at every subparser level, including cache deletion."""
    def __init__(self, *args, **kwargs):
        kwargs['allow_abbrev'] = False
        super().__init__(*args, **kwargs)


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f'Повторяющийся ключ JSON: {key}')
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f'Недопустимое значение JSON: {value}')


def make_parser():
    p = StrictParser(prog=APP_NAME+'-CLI', description='Консольный интерфейс анализа DLL. Qt не требуется.')
    p.add_argument('--json', action='store_true', help='Машиночитаемые события JSON Lines (допускается после команды)')
    p.add_argument('--version', action='version', version=APP_NAME+' v'+APP_VERSION)
    sub = p.add_subparsers(dest='command', required=True)
    for command, description in [('analyze', 'Анализ одной пары DLL'), ('batch', 'Анализ двух пар DLL (SteamClient и SteamUI)')]:
        s = sub.add_parser(command, help=description, description=description)
        s.add_argument('--json', action='store_true', default=argparse.SUPPRESS, help='Машиночитаемые события JSON Lines')
        for key in (*pair_fields(command), *COMMON_FIELDS):
            label = {'known':'Известная DLL', 'target':'Новая DLL', 'reference':'Эталонный TOML функций',
                     'interface_reference':'Эталонный TOML интерфейсов (необязательно)', 'hints':'Подсказки JSON',
                     'vt':'Version Tracking CSV', 'bsim_db':'Внешняя база BSim', 'bsim_json':'Внешний BSim JSON',
                     'ghidra':'Каталог Ghidra', 'cache':'Каталог кэша', 'output':'Базовый каталог результатов'}
            field = key.removeprefix('client_').removeprefix('ui_')
            s.add_argument('--'+key.replace('_','-'), default=argparse.SUPPRESS, metavar='PATH', help=label[field])
        s.add_argument('--config', type=Path, help='JSON-конфигурация; флаги имеют приоритет')
        s.add_argument('--enable', action='append', choices=tuple(OPTIONS), default=argparse.SUPPRESS, metavar='ALGORITHM', help='Включить алгоритм (можно повторять)')
        s.add_argument('--disable', action='append', choices=tuple(OPTIONS), default=argparse.SUPPRESS, metavar='ALGORITHM', help='Отключить алгоритм (можно повторять)')
        s.add_argument('--allow-architecture-mismatch', action='store_true', help='Явно подтвердить предупреждения об архитектуре DLL (в том числе в JSON-режиме)')
        s.add_argument('--list-algorithms', action='store_true', help='Показать идентификаторы и стандартное состояние алгоритмов')
        logs = s.add_mutually_exclusive_group()
        logs.add_argument('--verbose', dest='log', action='store_const', const='verbose', default=argparse.SUPPRESS, help='Подробный журнал')
        logs.add_argument('--quiet', dest='log', action='store_const', const='quiet', default=argparse.SUPPRESS, help='Только итог, предупреждения и ошибки')
        logs.add_argument('--normal', dest='log', action='store_const', const='normal', default=argparse.SUPPRESS, help='Обычный журнал')
        s.add_argument('--export', choices=EXPORT_MODES, default=argparse.SUPPRESS, help='Автоматический экспорт после успешного анализа')
        overwrite = s.add_mutually_exclusive_group()
        overwrite.add_argument('--overwrite', action='store_true', default=argparse.SUPPRESS, help='Разрешить замену существующих файлов экспорта')
        overwrite.add_argument('--no-overwrite', dest='overwrite', action='store_false', default=argparse.SUPPRESS, help='Запретить замену даже если она разрешена в JSON')
    add_parsers(sub)
    return p


def load_config(path, command):
    if path is None:
        return {}
    path = Path(path).expanduser().resolve()
    try:
        cfg = json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique_object, parse_constant=reject_constant)
    except (OSError, ValueError, UnicodeError) as exc:
        raise ParameterError(f'Не удалось прочитать конфигурацию {path}: {exc}') from exc
    if not isinstance(cfg, dict):
        raise ParameterError('Конфигурация должна быть объектом JSON')
    cfg = dict(cfg)
    if cfg.pop('command', command) != command:
        raise ParameterError('Команда в конфигурации не соответствует запуску')
    fields = set(pair_fields(command)) | set(COMMON_FIELDS)
    unknown = set(cfg) - fields - {'enable', 'disable', 'log', 'export', 'overwrite'}
    if unknown:
        raise ParameterError('Неизвестные параметры JSON: '+', '.join(sorted(unknown)))
    for key in fields & set(cfg):
        if cfg[key] is None and key.removeprefix('client_').removeprefix('ui_') in ('interface_reference','hints','vt','bsim_db','bsim_json'):
            del cfg[key]
            continue
        if not isinstance(cfg[key], str) or not cfg[key].strip():
            raise ParameterError(f'Параметр {key} должен быть непустой строкой пути')
        cfg[key] = resolve_path(cfg[key], path.parent)
    for key in ('enable', 'disable'):
        if key in cfg and (not isinstance(cfg[key], list) or any(not isinstance(v,str) or v not in OPTIONS for v in cfg[key])):
            raise ParameterError(f'{key}: ожидается массив известных идентификаторов алгоритмов')
    if 'log' in cfg and cfg['log'] not in ('normal','verbose','quiet'):
        raise ParameterError('log: допустимы normal, verbose, quiet')
    if set(cfg.get('enable', [])) & set(cfg.get('disable', [])):
        raise ParameterError('Один алгоритм одновременно включён и отключён в JSON')
    if 'export' in cfg and cfg['export'] not in EXPORT_MODES:
        raise ParameterError('export: допустимы '+', '.join(EXPORT_MODES))
    if 'overwrite' in cfg and type(cfg['overwrite']) is not bool:
        raise ParameterError('overwrite: ожидается true или false')
    return cfg


def build_request(args, cwd=None, cfg=None):
    cwd = Path(cwd or Path.cwd()).resolve()
    command = args.command
    fields = pair_fields(command)
    cfg = load_config(args.config, command) if cfg is None else cfg
    values = {k:cfg[k] for k in (*fields,*COMMON_FIELDS) if k in cfg}
    for key in (*fields,*COMMON_FIELDS):
        if hasattr(args,key):
            raw = getattr(args,key)
            if not raw.strip():
                raise ParameterError('Пустой путь: --'+key.replace('_','-'))
            values[key] = resolve_path(raw,cwd)
    if not values.get('ghidra') and os.environ.get('GHIDRA_HOME'):
        values['ghidra'] = resolve_path(os.environ['GHIDRA_HOME'],cwd)
    if not values.get('ghidra'):
        local = bundled_ghidra()
        if local: values['ghidra'] = str(local.resolve())
    if command == 'batch':
        for prefix, slot in SLOT_PREFIXES.items():
            if not any(prefix+'_'+k in values for k in ('known','reference')):
                ref = local_reference(slot)
                for internal, public in (('known','known'),('toml','reference'),('interface_toml','interface_reference')):
                    if internal in ref: values.setdefault(prefix+'_'+public,str(ref[internal].resolve()))
    required = ('known','target','reference') if command == 'analyze' else tuple(p+'_'+k for p in SLOT_PREFIXES for k in ('known','target','reference'))
    absent = [k for k in (*required,'ghidra') if not values.get(k)]
    if absent:
        raise ParameterError('Не указаны параметры: '+', '.join('--'+k.replace('_','-') for k in absent))
    settings = dict(DEFAULTS)
    # Never read or write GUI preferences. Defaults are shared, paths are resolved at CLI cwd.
    settings.update(ghidra=values['ghidra'],cache=values.get('cache',resolve_path('./analysis_cache',cwd)))
    double = command == 'batch'
    base_key = 'batch_results_base' if double else 'single_results_base'
    settings[base_key] = values.get('output',resolve_path('./results_batch' if double else './results',cwd))
    for layer in (cfg,vars(args)):
        enabled, disabled = set(layer.get('enable',[])),set(layer.get('disable',[]))
        if enabled & disabled:
            raise ParameterError('Один алгоритм одновременно включён и отключён: '+', '.join(sorted(enabled & disabled)))
        settings.update({k:True for k in enabled});settings.update({k:False for k in disabled})
    main = {}
    for public, internal in fields.items():
        if public not in values:
            continue
        if internal == 'known' or internal == 'target':
            main['single.'+internal] = values[public]
        elif internal.endswith('.target'):
            main[internal] = values[public]
        else:
            settings[internal] = values[public]
    req, errors, warnings = prepare_request(settings,main,double,cwd)
    # GUI reports bad optional paths as warnings, but CLI must not silently disregard explicitly supplied inputs.
    for job in req.jobs:
        for key in ('location_hints_file','vt_csv','db_path','bsim_json','interface_reference_toml'):
            path = job.kwargs.get(key)
            if path and not Path(path).is_file():
                errors.append(f'{job.slot}: не найден {key}: {path}')
    for warning in warnings:
        if any(warning.split(': ',1)[-1].startswith(label+':') for label in ('Интерфейсный TOML','Подсказки','VT CSV','BSim DB','BSim JSON')):
            errors.append(warning)
    if errors:
        raise InputError('\n'.join(errors))
    for job in req.jobs:
        validate_inputs(job)
    return req, warnings, getattr(args,'log',cfg.get('log','normal'))


def validate_inputs(job):
    """Read-only preflight with the same PE/TOML/hints parsers as the engine.

    BSim JSON is checked for readable syntax and top-level shape here; binary
    identity and evidence validity remain the responsibility of the engine.
    """
    checks = [('Известная DLL',job.values[1],PEImage),
              ('Новая DLL',job.values[2],PEImage),
              ('Эталонный TOML',job.values[3],parse_reference),
              ('Интерфейсный TOML',job.kwargs.get('interface_reference_toml'),parse_template),
              ('Подсказки',job.kwargs.get('location_hints_file'),load_location_hints),
              ('BSim JSON',job.kwargs.get('bsim_json'),validate_bsim_json)]
    for label,path,validator in checks:
        if not path:
            continue
        try:
            validator(path)
        except (ValueError,OSError,struct.error,UnicodeError) as exc:
            raise InputError(f'{job.slot}: {label}: {path}: {exc}') from exc


def validate_bsim_json(path):
    data = json.loads(Path(path).read_text(encoding='utf-8'), parse_constant=reject_constant)
    if not isinstance(data,dict) or data.get('status')!='ok' or not isinstance(data.get('functions'),list):
        raise ValueError('Ожидался объект BSim со status=ok и массивом functions')
    for row in data['functions']:
        if not isinstance(row,dict) or not isinstance(row.get('matches',[]),list) or any(not isinstance(hit,dict) for hit in row.get('matches',[])):
            raise ValueError('Неверная структура functions/matches в BSim JSON')


def analysis_statistics(request, result):
    """Use structured summaries, never scrape descriptions or journals."""
    summary = result.get('summary') or {}
    pairs = {}
    batch = len(request.jobs) > 1
    paths = {}
    if batch and result.get('folder'):
        try: paths, _ = select_run(result['folder'], True)
        except (OSError, ValueError): pass
    for job in request.jobs:
        item = (summary.get('pairs') or {}).get(job.slot, {}) if batch else result
        state = item.get('status', 'NOT_STARTED')
        data = summary if not batch else {}
        if batch and job.slot in paths and state != 'NOT_STARTED':
            _, data = result_state(paths[job.slot]); data = data or {}
        final = data.get('final_rva_v158') or {}
        interfaces = data.get('interface_toml_v159') or {}
        folder = paths.get(job.slot) if batch else result.get('folder')
        folder = folder if state != 'NOT_STARTED' and folder and Path(folder).is_dir() else None
        pairs[job.slot] = dict(status=state, folder=folder,
            rva={k:final.get(k) for k in ('mapped','total','nonunique_signatures','safe_to_write')},
            interfaces={k:interfaces.get(k) for k in ('status','resolved_tables','interfaces','mapped_methods','methods','safe_to_write')})
    return pairs


def execute(request, log='normal', operation_factory=AnalysisOperation, stdout=None, stderr=None, export_mode='none', overwrite=False, event=None):
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    op = operation_factory(request)
    interrupted = False
    result = None
    try:
        op.start()
        while result is None:
            try:
                kind, payload = op.events.get(timeout=.2)
                if kind == 'finished':
                    result = payload
                elif kind == 'folder':
                    if event: event('result_folder', path=payload)
                    if log != 'quiet': print('Папка результатов: '+payload,file=stderr,flush=True)
                elif kind == 'progress' and event:
                    done,total,slot,phase,detail = payload
                    message,ratio = detail if isinstance(detail,tuple) else (detail,None)
                    event('progress', pair='single' if len(request.jobs)==1 else slot,
                          phase=phase, completed_phases=done, total_phases=total,
                          percent=done*100//max(total,1), detail=message, detail_fraction=ratio)
                elif kind == 'pair' and event:
                    slot,status,item,index = payload
                    event('pair_status', pair=slot, status=status, description=(item or {}).get('description'))
                elif kind in ('log','phase_log') and log != 'quiet' and (log == 'verbose' or kind == 'phase_log' or important(payload)):
                    print(display_log(payload),file=stderr,flush=True)
                elif kind == 'log' and log == 'quiet' and important(payload) and any(x in payload.casefold() for x in ('ошиб','error','failed','предупреж','внимание')):
                    print(display_log(payload),file=stderr,flush=True)
            except queue.Empty:
                if not op.alive() and op.events.empty():
                    raise RuntimeError('Анализ завершился без итогового события')
            except KeyboardInterrupt:
                if not interrupted:
                    op.cancel(); interrupted = True
                    if event: event('cancel_requested')
                    print('Остановка анализа…',file=stderr,flush=True)
    finally:
        if result is None and op.alive():
            op.cancel()
        while op.alive():
            try:op.thread.join(.2)
            except KeyboardInterrupt:op.cancel();interrupted=True
    print('Статус: '+result['status'],file=stdout,flush=True)
    if result['folder']:
        print('Результаты: '+result['folder'],file=stdout,flush=True)
    summary = result.get('summary') or {}
    if len(request.jobs) == 1:
        final = summary.get('final_rva_v158') or {}
        if final:
            print(f"RVA: {final.get('mapped','—')}/{final.get('total','—')}",file=stdout,flush=True)
        interfaces = summary.get('interface_toml_v159') or {}
        if interfaces.get('interfaces') is not None:
            print(f"Таблицы: {interfaces.get('resolved_tables','—')}/{interfaces['interfaces']}; методы: {interfaces.get('mapped_methods','—')}/{interfaces.get('methods','—')}",file=stdout,flush=True)
    else:
        for slot, item in (summary.get('pairs') or {}).items():
            print(f"{slot}: {item['status']} — {item.get('description','')}",file=stdout,flush=True)
    if result.get('error'):
        print(result['error'],file=stderr,flush=True)
    code = {'OK':0,'FAILED':1,'PARTIAL':4,'CANCELLED':130}.get(result['status'],1)
    pairs = analysis_statistics(request, result)
    if code == 0 and any(isinstance(p['rva']['mapped'],int) and isinstance(p['rva']['total'],int)
                         and p['rva']['mapped'] < p['rva']['total'] for p in pairs.values()):
        code = 4
    if event: event('analysis_completed', status=result['status'], exit_code=130 if interrupted else code,
                    folder=result['folder'] or None, pairs=pairs, error=result.get('error') or None)
    if interrupted:
        return 130
    if export_mode != 'none':
        if code != 0:
            print('Автоэкспорт пропущен: анализ не завершён успешно.',file=stderr,flush=True)
        else:
            try:
                return export_results(result['folder'],export_mode,request_inputs(request),overwrite,stdout=stdout,stderr=stderr,**({'event':event} if event else {}))
            except KeyboardInterrupt:
                return 130
            except Exception as exc:
                print('Ошибка экспорта: '+str(exc),file=stderr,flush=True)
                if event: event('error', message=str(exc), operation='export')
                return 5
    return code


def _main(argv, event=None):
    parser = make_parser()
    args = parser.parse_args(argv)
    if event: event('started', command=args.command, version=APP_VERSION)
    if getattr(args,'list_algorithms',False):
        for key in OPTIONS:
            print(f"{key}: {'on' if DEFAULTS[key] else 'off'}")
        if event: event('algorithms', options={k:DEFAULTS[k] for k in OPTIONS})
        return 0
    try:
        extra = {'event':event} if event else {}
        if args.command == 'cache':
            code = cache_command(args, **extra)
            return 6 if code in (1,4) else code
        if args.command == 'export':
            from app.cli_operations import historical_command
            return historical_command(args, **extra)
        cfg = load_config(args.config,args.command)
        request,warnings,log = build_request(args,cfg=cfg)
        for warning in warnings:
            if event: event('warning', message=warning)
            print('Внимание: '+warning,file=sys.stderr,flush=True)
        if any(ARCHITECTURE_WARNING_PREFIX in w for w in warnings) and not args.allow_architecture_mismatch:
            if event or not sys.stdin.isatty():
                raise InputError('Для продолжения с предупреждением об архитектуре явно укажи --allow-architecture-mismatch')
            print('Всё равно продолжить анализ? [y/N]: ', end='', file=sys.stderr, flush=True)
            if sys.stdin.readline().strip().casefold() not in ('y', 'yes', 'д', 'да'):
                raise InputError('Анализ отменён: предупреждение об архитектуре не подтверждено')
        return execute(request,log,export_mode=getattr(args,'export',cfg.get('export','none')),overwrite=getattr(args,'overwrite',cfg.get('overwrite',False)),**extra)
    except ParameterError as exc:
        code,prefix,message=2,'Ошибка параметров: ',str(exc)
    except InputError as exc:
        code,prefix,message=3,'Ошибка входных данных: ',str(exc)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        code,prefix,message=1,'Ошибка: ',str(exc)
    print(prefix+message,file=sys.stderr,flush=True)
    if event: event('error', message=message, exit_code=code)
    return code


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # Global mode works before or after any command, including nested cache commands.
    stop = argv.index('--') if '--' in argv else len(argv)
    if '--json' not in argv[:stop]:
        return _main(argv)
    argv = [a for a in argv[:stop] if a!='--json'] + argv[stop:]
    event = EventWriter(sys.stdout)
    # Human text (including any unexpected Python print from a worker) stays on stderr.
    # The writer retains the original stdout stream.
    with redirect_stdout(sys.stderr):
        try:
            code = _main(argv,event)
        except SystemExit as exc:
            code = int(exc.code or 0)
            if code: event('error', message='Некорректные аргументы; подробности в stderr', exit_code=code)
            elif '--version' in argv: event('version', name=APP_NAME, version=APP_VERSION)
        except KeyboardInterrupt:
            code = 130
        event.finish(code)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
