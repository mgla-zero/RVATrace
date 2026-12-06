"""RVATrace computation and command-line entry point."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from app.reports.report_layout import report_root, initialize_layout
import shutil
import sys
import threading
import queue
import traceback
from app.core.pipeline_control import (OPTIONS, DEPENDENCIES, LATE_STAGES, missing_dependencies, reserve_results, successful, completion)

from app.core.cache_engine import (app_dir, atomic_json, find_headless, prepare_inventory,
                          prepare_project, sha256)
from app.core.pair_compare import COMPARISON_SCHEMA, write_comparison
from app.analysis.feature_validation import validate_inventory_features
from app.analysis.comparison_evidence import EVIDENCE_SCHEMA, build_evidence, write_evidence
from app.ghidra.vt_bridge import md5_file, load_vt_csv, annotate_vt, annotate_global_conflicts
from app.ghidra.vt_cache import prepare_vt
from app.ghidra.bsim_bridge import load_bsim_json, annotate_bsim
from app.ghidra.auto_bsim import prepare_auto_bsim
from app.reports.review_dashboard import write_review_csv
from app.analysis.candidate_engine import build_matching_review, write_matching_review
from app.analysis.deep_cfg import run_deep_review
from app.analysis.call_xref import run_xref_review
from app.analysis.data_xref import run_data_review
from app.analysis.table_alignment import run_table_review
from app.analysis.local_alignment import run_local_review
from app.analysis.interior_alignment import run_interior_review
from app.analysis.auto_location import run_auto_location
from app.analysis.adaptive_candidates import run_adaptive_review
from app.analysis.structural_recovery import run_structural_recovery
from app.analysis.joint_graph import run_joint_graph
from app.analysis.global_consistency import run_global_consistency
from app.analysis.usage_context import run_usage_review
from app.analysis.table_identity import run_table_identity_review
from app.analysis.table_family_verify import run_family_review
from app.analysis.positional_verification import run_positional_report
from app.analysis.table_crossvalidation import run_crossvalidation, rerun_from_previous_results
from app.analysis.deep_context_verify import run_deep_context, rerun_deep_from_previous_results
from app.analysis.table_usage_verify import run_table_usage, rerun_table_usage_from_previous_results
from app.analysis.owner_recovery import run_owner_recovery_in_process, rerun_owner_recovery
from app.analysis.owner_flow_verify import (run_owner_flow, rerun_owner_flow, owner_requests,
    rescore_owner_flow_from_cache)
from app.analysis.table_usage_verify import prepare_use_export
from app.analysis.automatic_recovery import run_automatic_recovery
from app.reports.rva_export import make_review, write_preview, save_approvals, export_approved_toml, approval_document
from app.core.pe_validation import PEImage
from app.core.pe_validation import validate_reference, read_pe_architecture, architecture_warnings
from app.core.reference_audit import parse_reference, build_reference_audit

from app.version import APP_NAME, APP_VERSION
from app.reports.pattern_export import destination as pattern_destination, validate_destination, save_pattern
from app.reports.result_storage import allocate_run, select_run, result_state, historical_inputs, history_availability, verify_history, verify_proposal
from app.core.analysis_control import AnalysisControl, AnalysisCancelled, PHASES, active, phase, checkpoint, current, detail
import time
from app.ui.shared.display_text import display_text, display_stage, display_log
from app.ui.shared.ui_catalog import report_name, diagnostic_name, algorithm_reports, categorize_reports, categorize_diagnostics
from app.ui.shared.preferences import preferences_path, load_preferences, save_preferences
from app.ui.shared.result_summary import read_summary, export_availability, STATUS, summary_text
from app.ui.shared.analysis_preflight import path_issues, inspect_cache, drop_path


def _write_feature_sidecars(project, inventory_path, rows):
    """Deterministic sidecars; rebuild them from inventory without launching Ghidra."""
    root = Path(project['project_dir'])/'feature_exports'
    root.mkdir(exist_ok=True)
    inventory_digest = sha256(inventory_path)
    groups = {
        'cfg_features': ('rva', 'body_ranges', 'cfg_status', 'cfg_blocks', 'cfg_edges',
                         'cfg_terminal_blocks', 'cfg_backward_edges'),
        'context_features': ('rva', 'direct_call_targets', 'direct_call_targets_truncated',
                             'abi_hypothesis', 'normalized_sha256', 'normalized_status',
                             'semantic_sha256', 'semantic_status'),
        'reference_features': ('rva', 'reference_features_status', 'reference_features_truncated',
                               'reference_count', 'reference_error_count',
                               'string_reference_tokens', 'data_reference_tokens'),
    }
    for group, names in groups.items():
        destination = root/('{}_v1_{}.jsonl'.format(group, inventory_digest[:16]))
        manifest = destination.with_suffix('.meta.json')
        if destination.exists() or manifest.exists():
            if not (destination.is_file() and manifest.is_file()):
                raise RuntimeError('Незавершённый sidecar {}. Проверь файлы кэша.'.format(destination))
            metadata = json.loads(manifest.read_text(encoding='utf-8'))
            if (metadata.get('complete') is not True or
                    metadata.get('source_inventory_sha256') != inventory_digest or
                    metadata.get('sidecar_sha256') != sha256(destination) or
                    metadata.get('rows') != len(rows)):
                raise RuntimeError('Повреждён sidecar: {}'.format(destination))
            continue
        tmp = destination.with_name(destination.name + '.partial')
        if tmp.exists():
            raise RuntimeError('Остался незавершённый экспорт: {}'.format(tmp))
        with tmp.open('w', encoding='utf-8') as fp:
            for row in rows:
                fp.write(json.dumps({k: row.get(k) for k in names}, ensure_ascii=False) + '\n')
        os.replace(tmp, destination)
        atomic_json(manifest, {'complete': True, 'source_inventory_sha256': inventory_digest,
                               'sidecar_sha256': sha256(destination), 'rows': len(rows),
                               'feature_schema': 1, 'group': group})


def load_location_hints(path):
    """Optional manual interpretation of ambiguous Ghidra function boundaries.

    A hint changes only the diagnostic status, not a candidate address.
    """
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(data, dict) or any(not isinstance(k, str) or v != 'INSIDE_FUNCTION'
                                         for k, v in data.items()):
        raise ValueError('JSON подсказок: объект {"TOML_SECTION": "INSIDE_FUNCTION"}')
    return data


def run_pair(ghidra_home, known_dll, target_dll, reference_toml, output_dir,
             cache_dir=None, db_path=None, similarity=0.7, max_results=32,
             progress=print, location_hints_file=None, vt_csv=None,
             auto_vt=False, bsim_json=None, auto_bsim=False, deep_cfg_enabled=False,
             xref_enabled=False, data_xrefs_enabled=False, table_alignment_enabled=False, local_alignment_enabled=False, interior_enabled=False,
             auto_location_enabled=True, adaptive_enabled=True, structural_recovery_enabled=True,
             joint_graph_enabled=True, global_consistency_enabled=True, usage_enabled=True, identity_enabled=True, family_enabled=True, positional_enabled=True, crossvalidation_enabled=True, deep_context_enabled=True, table_usage_enabled=True, owner_recovery_enabled=True, owner_flow_enabled=True, automatic_recovery_enabled=True, interface_reference_toml=None,
             late_pipeline_enabled=True, dispatch_enabled=True, grouped_results=False):
    phase(PHASES[0])
    arguments = locals().copy()
    selected = {key: bool(arguments[param]) for key,param in OPTIONS.items()}
    find_headless(ghidra_home)  # Fail early, before anything is changed.
    known = Path(known_dll).expanduser().resolve()
    target = Path(target_dll).expanduser().resolve()
    for file in (known, target):
        if not file.is_file() or file.suffix.lower() not in ('.dll', '.exe'):
            raise ValueError('Не найден DLL/EXE: ' + str(file))
    for warning in architecture_warnings(read_pe_architecture(known), read_pe_architecture(target),
                                         bool(interface_reference_toml)):
        progress('Внимание: '+warning)
    refs = parse_reference(reference_toml)
    def initial_hash(path):
        if current() is None:return sha256(path)
        h=hashlib.sha256();size=path.stat().st_size;done=0
        with path.open('rb') as fp:
            for block in iter(lambda:fp.read(2*1024*1024),b''):
                checkpoint();h.update(block);done+=len(block)
                detail((f'SHA-256 {path.name}: {done}/{size} байт',done/max(size,1)))
        return h.hexdigest()
    kh, th = initial_hash(known), initial_hash(target)
    same_binaries = kh == th
    out = reserve_results(output_dir)
    if grouped_results:
        out = initialize_layout(out)
    progress('Папка текущего запуска: '+str(out))
    for stage, deps in missing_dependencies(selected, bool(vt_csv)).items():
        progress('Внимание: '+stage+' требует '+', '.join(deps))
    cache = Path(cache_dir).expanduser().resolve() if cache_dir else app_dir()/'analysis_cache'
    cache.mkdir(parents=True, exist_ok=True)
    manual_hints = load_location_hints(location_hints_file)
    hints = dict(manual_hints)
    if hints:
        unknown = set(hints) - {r['section'] for r in refs}
        if unknown:
            raise ValueError('Неизвестные секции TOML в подсказках: ' + ', '.join(sorted(unknown)))
    progress('Известная DLL SHA-256: ' + kh)
    progress('Новая DLL SHA-256: ' + th)
    phase(PHASES[1])
    k_project = prepare_project(ghidra_home, known, cache, out, 'known', progress)
    phase(PHASES[2])
    n_project = prepare_project(ghidra_home, target, cache, out, 'target', progress)
    phase(PHASES[3])
    known_inv_path, known_inv = prepare_inventory(ghidra_home, k_project, out, 'known', progress)
    phase(PHASES[4])
    new_inv_path, new_inv = prepare_inventory(ghidra_home, n_project, out, 'target', progress)
    phase(PHASES[5])
    auto_location_status = None
    if auto_location_enabled:
        try:
            hints, auto_location_status = run_auto_location(
                ghidra_home, k_project, refs, known_inv, out, cache, kh,
                explicit_hints=manual_hints, progress=progress)
        except Exception as exc:
            auto_location_status = {'status':'failed', 'message':str(exc)}
            hints = dict(manual_hints)
            progress('Auto-location: диагностика недоступна; применены только ручные подсказки: '+str(exc))
    phase(PHASES[6])
    progress('Проверяю эталонный TOML относительно известной DLL...')
    toml_check, validation_rows = validate_reference(
        known, reference_toml, known_inv, out/'reference_validation.csv',
        return_rows=True, location_hints=hints)
    # Pair cache keys include BOTH inventory contents and the comparison algorithm version.
    # Old pair summaries remain untouched; v0.8 creates a separate comparison cache.
    pair_key = hashlib.sha256(('pair-v2:' + kh + ':' + th).encode('ascii')).hexdigest()[:24]
    pair_cache = cache/'comparisons'/pair_key
    pair_cache.mkdir(parents=True, exist_ok=True)
    compare_input = json.dumps({
        'known_inventory_sha256': sha256(known_inv_path),
        'target_inventory_sha256': sha256(new_inv_path),
        'algorithm_schema': COMPARISON_SCHEMA,
        'evidence_schema': EVIDENCE_SCHEMA,
        'app_version': '0.16.3',
    }, sort_keys=True)
    comparison_key = hashlib.sha256(compare_input.encode('utf-8')).hexdigest()[:24]
    compare_path = pair_cache/('comparison_' + comparison_key + '.json')
    if compare_path.is_file():
        comparison = json.loads(compare_path.read_text(encoding='utf-8'))
        if comparison.get('comparison_schema') != COMPARISON_SCHEMA:
            raise RuntimeError('Неверная схема кэша сравнения: ' + str(compare_path))
        progress('Сравнение функций извлечено из кэша пары DLL.')
    else:
        comparison = write_comparison(known_inv, new_inv, compare_path)
        progress('Сформирована сводка сравнения функций.')
    shutil.copyfile(compare_path, out/'comparison_summary.json')

    # Feature sidecars are regenerated when inventory content changes.
    features_known = validate_inventory_features(known_inv)
    features_target = validate_inventory_features(new_inv)
    for project, inv_path, inventory in ((k_project, known_inv_path, known_inv),
                                         (n_project, new_inv_path, new_inv)):
        _write_feature_sidecars(project, inv_path, inventory)

    evidence = build_evidence(refs, validation_rows, known_inv, new_inv, location_hints=hints)
    phase(PHASES[7])
    vt_source = Path(vt_csv).expanduser().resolve() if vt_csv else None
    vt_cache_info = None
    vt_error = None
    if not vt_source and auto_vt:
        try:
            vt_source, vt_cache_info = prepare_vt(ghidra_home, known, target, cache, out, progress)
        except Exception as exc:
            # An optional independent correlator may fail without invalidating
            # the successful inventory/TOML comparison. Preserve VT logs.
            vt_error = str(exc)
            progress('Автоматический VT не выполнен; основной отчёт останется доступен: ' + vt_error)
    vt_report_copy = None
    if vt_source:
        try:
            mappings, vt_metrics = load_vt_csv(vt_source, md5_file(known), md5_file(target))
            evidence = annotate_vt(evidence, mappings, vt_metrics)
            # The user-facing results folder also gets a descriptively named copy.
            if vt_source:
                vt_report_copy = out / (vt_source.name if vt_source.name.startswith('vt_') else 'vt_manual.csv')
                if vt_source.resolve() != vt_report_copy.resolve():
                    tmp_vt = vt_report_copy.with_name(vt_report_copy.name + '.partial')
                    if tmp_vt.exists():
                        raise RuntimeError('Незавершённая копия VT CSV в результатах: ' + str(tmp_vt))
                    shutil.copyfile(vt_source, tmp_vt)
                    os.replace(tmp_vt, vt_report_copy)
            progress('Version Tracking проверен: {} соответствий'.format(vt_metrics['vt_rows']))
        except Exception as exc:
            vt_error = str(exc)
            vt_source = None
            vt_report_copy = None
            progress('VT отклонён: '+vt_error)
    annotate_global_conflicts(evidence)

    phase(PHASES[8])
    bsim_status = None
    bsim_path = Path(bsim_json).expanduser().resolve() if bsim_json else None
    if auto_bsim and not db_path and not bsim_path:
        progress('BSim: запускаю автоматическое создание / чтение кэша для пары DLL...')
        try:
            auto_path, maps, auto_metrics = prepare_auto_bsim(
                ghidra_home, known, target, refs, k_project, n_project,
                cache, out, similarity=similarity, max_results=max_results,
                progress=progress)
            annotate_bsim(evidence, maps, auto_metrics)
            report_copy = out / auto_path.name
            if auto_path.resolve() != report_copy.resolve():
                partial_copy = report_copy.with_name(report_copy.name + '.partial')
                if partial_copy.exists():
                    raise RuntimeError('Осталась незавершённая копия BSim: ' + str(partial_copy))
                shutil.copyfile(auto_path, partial_copy)
                os.replace(partial_copy, report_copy)
            bsim_status = {'status': 'ok', 'mode': 'auto_cached',
                           'database_cache_hit': auto_metrics['database_cache_hit'],
                           'query_cache_hit': auto_metrics['query_cache_hit'],
                           'database_rebuilt_for_recovery': auto_metrics.get('database_rebuilt_for_recovery', False),
                           'database_integrity_warning': auto_metrics.get('database_integrity_warning'),
                           'database_file': auto_metrics['database_file'],
                           'query_file': auto_metrics['query_file'],
                           'result_copy': str(report_copy),
                           'accepted_hits': auto_metrics['accepted_hits'],
                           'queried_source_functions': auto_metrics['queried_source_functions']}
            progress('BSim: отчёт обновлён; подходящих совпадений: {}'.format(auto_metrics['accepted_hits']))
        except Exception as exc:
            bsim_status = {'status': 'failed', 'mode': 'auto_cached', 'message': str(exc)}
            progress('Автоматический BSim не завершён (основной анализ сохранён): ' + str(exc))
    elif db_path:
        if auto_bsim:
            progress('BSim: вручную выбранная база имеет приоритет над автоматическим кэшем.')
        progress('BSim: выполняю запрос к готовой H2-базе, если она доступна...')
        try:
            from app.ghidra.external_bsim import run_analysis
            bsim = run_analysis(ghidra_home, db_path, target, out,
                                similarity=similarity, max_results=max_results,
                                reference_toml=reference_toml, cache_dir=cache,
                                expected_reference_md5=md5_file(known))
            bsim_path = out/'bsim_results.json'
            bsim_status = {'status': 'ok', 'entries_with_hits': bsim.get('bsim_hit_entries'),
                           'report': 'toml_audit.csv'}
            progress('BSim: подготовлен диагностический JSON из H2-базы.')
        except Exception as exc:
            bsim_status = {'status': 'failed', 'message': str(exc)}
            bsim_path = None
            progress('BSim не выполнен: ' + str(exc))
    if bsim_path and not (bsim_status and bsim_status.get('mode') == 'auto_cached'):
        try:
            mappings, metrics = load_bsim_json(bsim_path, md5_file(known), md5_file(target),
                                                PEImage(known).image_base)
            annotate_bsim(evidence, mappings, metrics)
            if bsim_status is None:
                bsim_status = {'status': 'ok', 'source': str(bsim_path)}
            progress('BSim: результаты связаны с отчётом по TOML, без изменения адресов.')
        except Exception as exc:
            bsim_status = {'status': 'failed', 'message': str(exc)}
            progress('BSim JSON отклонён при сверке исходных бинарников: ' + str(exc))

    phase(PHASES[9])
    matching_status = None
    try:
        progress('v0.9.4: объединяю кандидатов кода, VT и BSim; сравниваю контекст...')
        matching = build_matching_review(evidence, known_inv, new_inv,
                                         pair_identity={'known_sha256': kh, 'target_sha256': th})
        matching_status = {'status': 'ok', **write_matching_review(out, matching)}
        progress('v0.9.4: всего вариантов {}, из них новых {}; '
                 'изменений первой гипотезы {}'.format(
                     matching_status['union_candidates'],
                     matching_status['added_candidates_from_vt_or_bsim'],
                     matching_status['changed_top_hypotheses']))
    except Exception as exc:
        matching_status = {'status': 'failed', 'message': str(exc)}
        progress('v0.9.4: дополнительная диагностика не готова: ' + str(exc))
    phase(PHASES[10])
    deep_status = None
    if deep_cfg_enabled and matching_status and matching_status.get('status') == 'ok':
        try:
            progress('v0.9.5: экспортирую подробные CFG только для спорных записей...')
            deep_status = run_deep_review(ghidra_home, k_project, n_project, matching, out, progress)
            progress('v0.9.5: глубокая проверка: {}.'.format(deep_status.get('status')))
        except Exception as exc:
            deep_status = {'status':'failed', 'message':str(exc)}
            progress('v0.9.5: подробный CFG недоступен, прежний анализ сохранён: ' + str(exc))
    phase(PHASES[11])
    xref_status = None
    if xref_enabled and matching_status and matching_status.get('status') == 'ok':
        try:
            progress('v0.9.6: экспортирую входящие и исходящие XREF спорных функций...')
            xref_status = run_xref_review(
                ghidra_home, k_project, n_project, matching, out,
                vt_csv=vt_source, known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,
                progress=progress)
            progress('v0.9.6: XREF-отчёт: {}.'.format(xref_status.get('status')))
        except Exception as exc:
            xref_status = {'status': 'failed', 'message': str(exc)}
            progress('v0.9.6: XREF-экспорт не выполнен, обычные отчёты сохранены: ' + str(exc))
    phase(PHASES[12])
    data_status = None
    if data_xrefs_enabled and matching_status and matching_status.get('status') == 'ok':
        try:
            progress('v0.9.7: анализ ссылок на данные и таблиц указателей функций...')
            data_status = run_data_review(
                ghidra_home, k_project, n_project, matching, out,
                vt_csv=vt_source, known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,
                progress=progress)
            progress('v0.9.7: Data XREF отчёт: {}.'.format(data_status.get('status')))
        except Exception as exc:
            data_status = {'status':'failed', 'message':str(exc)}
            progress('v0.9.7: Data XREF не выполнен, прежние отчёты сохранены: '+str(exc))
    phase(PHASES[13])
    table_status = None
    if table_alignment_enabled and matching_status and matching_status.get('status') == 'ok':
        try:
            progress('v0.9.9: проверка объединённых кандидатов и групп таблиц указателей...')
            table_status = run_table_review(
                ghidra_home, k_project, n_project, matching, out,
                vt_csv=vt_source, known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,
                progress=progress, location_hints=hints)
            progress('v0.9.9: Table Alignment: {}.'.format(table_status.get('status')))
        except Exception as exc:
            table_status = {'status':'failed','message':str(exc)}
            progress('v0.9.9: полный анализ таблиц недоступен; предыдущие отчёты сохранены: '+str(exc))
    phase(PHASES[14])
    local_status = None
    if local_alignment_enabled and matching_status and matching_status.get('status') == 'ok':
        if vt_source:
            try:
                progress('v0.10.0: строю карту локальных смещений RVA по VT и проверяю все варианты...')
                local_status = run_local_review(
                    matching, vt_source, out, md5_file(known), md5_file(target),
                    location_hints=hints,known_sha256=kh,target_sha256=th,progress=progress)
                progress('v0.10.0: Local RVA: {}.'.format(local_status.get('status')))
            except Exception as exc:
                local_status = {'status':'failed', 'message':str(exc)}
                progress('v0.10.0: локальная карта недоступна; остальные отчёты сохранены: '+str(exc))
        else:
            local_status = {'status':'skipped','reason':'VT CSV is unavailable'}
            progress('v0.10.0: локальная карта пропущена: нет VT CSV.')
    phase(PHASES[15])
    adaptive_status = None
    if adaptive_enabled and matching_status and matching_status.get('status') == 'ok':
        if local_status and local_status.get('status') == 'ok':
            try:
                local_payload = json.loads((out/'local_alignment_review.json').read_text(encoding='utf-8'))
                adaptive_status = run_adaptive_review(matching,local_payload,out,progress=progress)
            except Exception as exc:
                adaptive_status = {'status':'failed','message':str(exc)}
                progress('Adaptive RVA: диагностика недоступна: '+str(exc))
        else:
            adaptive_status = {'status':'skipped','reason':'Local review unavailable'}
    phase(PHASES[16])
    structural_status = None
    if structural_recovery_enabled and adaptive_status and adaptive_status.get('status') == 'ok':
        try:
            adaptive_payload = json.loads((out/'adaptive_review.json').read_text(encoding='utf-8'))
            loc_file = out/'auto_location_review.json'
            locations = (json.loads(loc_file.read_text(encoding='utf-8')) if
                         auto_location_status and auto_location_status.get('status') == 'ok'
                         and loc_file.is_file() else None)
            structural_status = run_structural_recovery(matching,adaptive_payload,
                known_inv,new_inv,out,locations=locations,progress=progress)
        except Exception as exc:
            structural_status = {'status':'failed','message':str(exc)}
            progress('Structural recovery: диагностика недоступна: '+str(exc))
    phase(PHASES[17])
    joint_graph_status = None
    if joint_graph_enabled and adaptive_status and adaptive_status.get('status') == 'ok':
        try:
            adaptive_payload = json.loads((out/'adaptive_review.json').read_text(encoding='utf-8'))
            recovery_payload = None
            if structural_status and structural_status.get('status') == 'ok':
                recovery_payload = json.loads((out/'structural_recovery_review.json').read_text(encoding='utf-8'))
            loc_file = out/'auto_location_review.json'
            locations = (json.loads(loc_file.read_text(encoding='utf-8')) if
                         auto_location_status and auto_location_status.get('status') == 'ok'
                         and loc_file.is_file() else None)
            joint_graph_status = run_joint_graph(matching, adaptive_payload, recovery_payload,
                known_inv, new_inv, out, locations=locations, progress=progress)
        except Exception as exc:
            joint_graph_status = {'status':'failed','message':str(exc)}
            progress('Joint graph: диагностика недоступна: '+str(exc))
    phase(PHASES[18])
    global_consistency_status = None
    if global_consistency_enabled and joint_graph_status and joint_graph_status.get('status')=='ok':
        try:
            joint_payload=json.loads((out/'joint_graph_review.json').read_text(encoding='utf-8'))
            adaptive_payload=json.loads((out/'adaptive_review.json').read_text(encoding='utf-8'))
            loc_path=out/'auto_location_review.json'
            loc_payload=(json.loads(loc_path.read_text(encoding='utf-8')) if
                         auto_location_status and auto_location_status.get('status')=='ok'
                         and loc_path.is_file() else None)
            global_consistency_status=run_global_consistency(
                joint_payload,adaptive_payload,out,locations=loc_payload,progress=progress)
        except Exception as exc:
            global_consistency_status={'status':'failed','message':str(exc)}
            progress('Global consistency: диагностика недоступна: '+str(exc))
    elif global_consistency_enabled:
        global_consistency_status={'status':'skipped','reason':'Joint graph unavailable'}
    phase(PHASES[19])
    usage_status = None
    if usage_enabled and joint_graph_status and joint_graph_status.get('status') == 'ok':
        try:
            joint_payload = json.loads((out/'joint_graph_review.json').read_text(encoding='utf-8'))
            progress('v0.10.8: проверяю конкретные места использования функций и таблиц...')
            usage_status = run_usage_review(ghidra_home, k_project, n_project,
                matching, joint_payload, out,
                vt_csv=vt_source,
                known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,
                progress=progress)
            progress('v0.10.8: Usage Sites: {}, кандидатов: {}.'.format(
                usage_status.get('status'), usage_status.get('candidates',0)))
        except Exception as exc:
            usage_status = {'status':'failed','message':str(exc)}
            progress('v0.10.8: экспорт мест использования не выполнен: '+str(exc))
    elif usage_enabled:
        usage_status = {'status':'skipped','reason':'Joint graph is unavailable'}
    phase(PHASES[20])
    identity_status = None
    if identity_enabled and usage_status and usage_status.get('status') == 'ok':
        try:
            joint_payload = json.loads((out/'joint_graph_review.json').read_text(encoding='utf-8'))
            progress('v0.10.9 Hotfix 1: проверяю принадлежность обращений к конкретным массивам и слотам...')
            identity_status = run_table_identity_review(ghidra_home,k_project,n_project,
                matching,joint_payload,out,vt_csv=vt_source,
                known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,progress=progress)
            progress('v0.10.9 Hotfix 1: проверены таблицы: {} групп / {} кандидатов.'.format(
                identity_status.get('groups',0), identity_status.get('candidates',0)))
        except Exception as exc:
            identity_status = {'status':'failed','message':str(exc)}
            progress('v0.10.9 Hotfix 1: подтверждение таблиц недоступно: '+str(exc))
    elif identity_enabled:
        identity_status = {'status':'skipped','reason':'Usage-site review unavailable'}
    phase(PHASES[21])
    family_status = None
    if family_enabled and identity_status and identity_status.get('status') == 'ok':
        try:
            joint_payload = json.loads((out/'joint_graph_review.json').read_text(encoding='utf-8'))
            identity_payload = json.loads((out/'table_identity_review.json').read_text(encoding='utf-8'))
            progress('v0.10.9 HF2: проверяю полную структуру массивов и причины отбраковки ссылок...')
            family_status = run_family_review(ghidra_home,k_project,n_project,
                matching,joint_payload,identity_payload,out,known_inv,new_inv,
                vt_csv=vt_source,known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,progress=progress)
            progress('v0.10.9 HF2: {} групп, {} вариантов, {} пар массивов.'.format(
                family_status.get('groups',0),family_status.get('candidates',0),
                family_status.get('run_pairs',0)))
        except Exception as exc:
            family_status={'status':'failed','message':str(exc)}
            progress('v0.10.9 HF2: проверка семейств таблиц недоступна: '+str(exc))
    elif family_enabled:
        family_status={'status':'skipped','reason':'Strict table identity review unavailable'}
    phase(PHASES[22])
    positional_status = None
    if positional_enabled and family_status and family_status.get('status') == 'ok':
        try:
            progress('v0.10.10: сопоставляю методы по позициям в проверяемых массивах (обучение/контроль)...')
            positional_status=run_positional_report(out)
            positional_report=json.loads((out/'positional_review.json').read_text(encoding='utf-8'))
            if positional_report.get('pair_identity') != {'known_sha256':kh,'target_sha256':th}:
                raise ValueError('Несовпадение SHA-256 пары DLL в позиционном отчёте')
            progress('v0.10.10: {} групп, {} кандидатов, {} структурных лидеров для проверки.'.format(
                positional_status.get('groups',0),positional_status.get('candidates',0),
                positional_status.get('review_leads',0)))
        except Exception as exc:
            positional_status={'status':'failed','message':str(exc)}
            progress('v0.10.10: позиционная диагностика недоступна: '+str(exc))
    elif positional_enabled:
        positional_status={'status':'skipped','reason':'Полный анализ массивов v0.10.9 HF2 недоступен'}
    phase(PHASES[23])
    crossvalidation_status = None
    if crossvalidation_enabled and identity_status and identity_status.get('status')=='ok' and joint_graph_status and joint_graph_status.get('status')=='ok':
        try:
            joint_payload=json.loads((out/'joint_graph_review.json').read_text(encoding='utf-8'))
            identity_payload=json.loads((out/'table_identity_review.json').read_text(encoding='utf-8'))
            progress('v0.10.11: проверка по полным исходным таблицам, скрытая четверть, причины неполноты альтернатив...')
            crossvalidation_status=run_crossvalidation(ghidra_home,k_project,n_project,
                matching,joint_payload,identity_payload,known_inv,new_inv,out,
                vt_source, md5_file(known) if vt_source else None,
                md5_file(target) if vt_source else None, progress=progress)
            progress('v0.10.11: {} групп, {} вариантов, {} структурных лидеров для проверки'.format(
                crossvalidation_status.get('groups',0),crossvalidation_status.get('candidates',0),
                crossvalidation_status.get('review_leads',0)))
        except Exception as exc:
            crossvalidation_status={'status':'failed','message':str(exc)}
            progress('v0.10.11: новый диагностический этап недоступен: '+str(exc))
    elif crossvalidation_enabled:
        crossvalidation_status={'status':'skipped','reason':'Requires completed joint graph and table identity reviews'}
    phase(PHASES[24])
    deep_context_status = None
    if deep_context_enabled and crossvalidation_status and crossvalidation_status.get('status')=='ok':
        try:
            payload=json.loads((out/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
            deep_context_status=run_deep_context(ghidra_home,k_project,n_project,payload,out,progress)
            progress('v0.10.12: P-code контекст для {} групп.'.format(deep_context_status.get('groups',0)))
        except Exception as exc:
            deep_context_status={'status':'failed','message':str(exc)}
            progress('v0.10.12: новый диагностический этап недоступен: '+str(exc))
    elif deep_context_enabled:
        deep_context_status={'status':'skipped','reason':'Requires completed v0.10.11 cross-validation'}
    phase(PHASES[25])
    table_usage_status = None
    if table_usage_enabled and crossvalidation_status and crossvalidation_status.get('status') == 'ok':
        try:
            crossval=json.loads((out/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
            table_usage_status=run_table_usage(ghidra_home,k_project,n_project,crossval,
                out,vt_csv=vt_source,
                known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,progress=progress)
            progress('v0.10.13: {} unique table pairs, {} selected functions'.format(
                table_usage_status.get('table_pairs_tested',0),table_usage_status.get('groups',0)))
        except Exception as exc:
            table_usage_status={'status':'failed','message':str(exc)}
            progress('v0.10.13: статические обращения к таблицам недоступны: '+str(exc))
    elif table_usage_enabled:
        table_usage_status={'status':'skipped','reason':'Requires completed v0.10.11 cross-validation'}
    phase(PHASES[26])
    owner_recovery_status = None
    if owner_recovery_enabled and crossvalidation_status and crossvalidation_status.get('status') == 'ok':
        try:
            crossval=json.loads((out/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
            owner_recovery_status=run_owner_recovery_in_process(
                ghidra_home,k_project,n_project,crossval,out,known_inv,new_inv,
                vt_csv=vt_source,
                known_md5=md5_file(known) if vt_source else None,
                target_md5=md5_file(target) if vt_source else None,progress=progress)
            progress('v0.10.14: independently mapped {} of {} table owners'.format(
                owner_recovery_status.get('recovered_owners',0),
                owner_recovery_status.get('unique_source_owners',0)))
        except Exception as exc:
            owner_recovery_status={'status':'failed','message':str(exc)}
            progress('v0.10.14: сопоставление владельцев недоступно: '+str(exc))
    elif owner_recovery_enabled:
        owner_recovery_status={'status':'skipped','reason':'Requires complete v0.10.11 cross-validation'}
    phase(PHASES[27])
    owner_flow_status = None
    if owner_flow_enabled and crossvalidation_status and crossvalidation_status.get('status')=='ok':
        try:
            from app.analysis.table_usage_verify import prepare_selection
            crossval=json.loads((out/'table_crossvalidation_review.json').read_text(encoding='utf-8'))
            selection=prepare_selection(crossval)
            k_uses,_=prepare_use_export(ghidra_home,k_project,selection['known_requests'],out,'known',progress)
            n_uses,_=prepare_use_export(ghidra_home,n_project,selection['target_requests'],out,'target',progress)
            owner_flow_status=run_owner_flow(ghidra_home,selection,k_uses,n_uses,k_project,n_project,out,progress)
            progress('v0.10.15: {} source owner(s), {} target owner(s), {} provisional lead(s)'.format(
                owner_flow_status.get('source_owners',0),owner_flow_status.get('target_owners',0),
                owner_flow_status.get('owner_leads',0)))
        except Exception as exc:
            owner_flow_status={'status':'failed','message':str(exc)}
            progress('v0.10.15: targeted owner-flow verification unavailable: '+str(exc))
    elif owner_flow_enabled:
        owner_flow_status={'status':'skipped','reason':'Requires completed v0.10.11 cross-validation'}
    phase(PHASES[28])
    interior_status = None
    if interior_enabled and matching_status and matching_status.get('status') == 'ok':
        try:
            progress('v0.10.2: проверяю инструкции в особых/внутренних RVA...')
            local_payload = None
            if local_status and local_status.get('status') == 'ok':
                local_payload = json.loads((out/'local_alignment_review.json').read_text(encoding='utf-8'))
            # Suspected split boundaries are compared in instruction windows,
            # but NOT promoted to confirmed location hints or ordinary VT anchors.
            review_hints=dict(hints)
            if auto_location_status and auto_location_status.get('status') == 'ok':
                loc_report=json.loads((out/'auto_location_review.json').read_text(encoding='utf-8'))
                for loc in loc_report.get('items',[]):
                    if loc.get('interpretation') == 'SUSPECTED_INTERIOR':
                        review_hints[loc['section']]='INSIDE_FUNCTION'
            interior_status = run_interior_review(
                ghidra_home, k_project, n_project, matching, local_payload, out,
                hints=review_hints, progress=progress)
            progress('v0.10.2: внутренние инструкции: {}.'.format(interior_status.get('status')))
        except Exception as exc:
            interior_status = {'status': 'failed', 'message': str(exc)}
            progress('v0.10.2: экспорт внутренних инструкций недоступен; основной анализ сохранён: ' + str(exc))
    write_evidence(out/'evidence_report.json', out/'evidence_report.csv', evidence)
    phase(PHASES[29])
    review_stats = write_review_csv(out/'review_summary.csv', evidence)
    progress('Готов отчёт по конкретным записям TOML: {}'.format(evidence['counts']))
    summary = {
        'version': APP_VERSION, 'mode': 'two_binary_cache_and_audit', 'result_dir':str(out),
        'selected_options':selected,
        'same_binary_sha256': same_binaries,
        'known': {'sha256': kh, 'path': str(known), 'cached_project': k_project['cached_project'],
                  'project_path': k_project['project_dir'], 'inventory': str(known_inv_path),
                  'cache_warnings': k_project['cache_warnings'], 'feature_quality': features_known},
        'target': {'sha256': th, 'path': str(target), 'cached_project': n_project['cached_project'],
                   'project_path': n_project['project_dir'], 'inventory': str(new_inv_path),
                   'cache_warnings': n_project['cache_warnings'], 'feature_quality': features_target},
        'toml_reference': {'path': str(Path(reference_toml).resolve()), 'entries': len(refs),
                           'validation': toml_check},
        'comparison': comparison, 'per_reference_evidence': evidence['counts'],
        'evidence_diagnostics': evidence['diagnostics'],
        'review_summary': review_stats,
        'candidate_matching': matching_status,
        'deep_cfg': deep_status,
        'call_xrefs': xref_status,
        'data_xrefs': data_status,
        'table_alignment': table_status,
        'local_alignment': local_status,
        'interior_alignment': interior_status,
        'auto_location': auto_location_status,
        'adaptive_candidates': adaptive_status,
        'structural_recovery': structural_status,
        'joint_graph': joint_graph_status,
        'global_consistency': global_consistency_status,
        'usage_context': usage_status,
        'table_identity': identity_status,
        'table_family': family_status,
        'positional_alignment': positional_status,
        'table_crossvalidation': crossvalidation_status,
        'deep_context': deep_context_status,
        'table_usage': table_usage_status,
        'owner_recovery': owner_recovery_status,
        'owner_flow': owner_flow_status,
        'effective_location_hints': hints,
        'location_hints_file': str(Path(location_hints_file).resolve()) if location_hints_file else None,
        'vt_file': str(vt_source) if vt_source else None,
        'vt_results_copy': str(vt_report_copy) if vt_report_copy else None,
        'vt_cache': vt_cache_info,
        'vt_error': vt_error,
        'vt_diagnostics': evidence.get('vt_summary'),
        'bsim': bsim_status,
        'bsim_diagnostics': evidence.get('bsim_summary'),
        'outputs': ['analysis_summary.json', 'comparison_summary.json',
                    'reference_validation.csv', 'evidence_report.json', 'evidence_report.csv',
                    'candidate_comparison.csv', 'review_summary.csv'] +
                    (['matching_review.json', 'matching_summary.csv', 'matching_candidates.csv']
                     if matching_status and matching_status['status'] == 'ok' else []) +
                    (deep_status.get('files', []) if deep_status and deep_status.get('status') == 'ok' else []) +
                    (xref_status.get('files', []) if xref_status and xref_status.get('status') == 'ok' else []) +
                    (data_status.get('files', []) if data_status and data_status.get('status') == 'ok' else []) +
                    (table_status.get('files', []) if table_status and table_status.get('status') == 'ok' else []) +
                    (local_status.get('files', []) if local_status and local_status.get('status') == 'ok' else []) +
                    (interior_status.get('files', []) if interior_status and interior_status.get('status') == 'ok' else []) +
                    (auto_location_status.get('files', []) if auto_location_status and auto_location_status.get('status') == 'ok' else []) +
                    (adaptive_status.get('files', []) if adaptive_status and adaptive_status.get('status') == 'ok' else []) +
                    (structural_status.get('files', []) if structural_status and structural_status.get('status') == 'ok' else []) +
                    (joint_graph_status.get('files', []) if joint_graph_status and joint_graph_status.get('status') == 'ok' else []) +
                    (global_consistency_status.get('files', []) if global_consistency_status and global_consistency_status.get('status') == 'ok' else []) +
                    (usage_status.get('files', []) if usage_status and usage_status.get('status') == 'ok' else []) +
                    (identity_status.get('files', []) if identity_status and identity_status.get('status') == 'ok' else []) +
                    (family_status.get('files', []) if family_status and family_status.get('status') == 'ok' else []) +
                    (positional_status.get('files', []) if positional_status and positional_status.get('status') == 'ok' else []) +
                    (crossvalidation_status.get('files', []) if crossvalidation_status and crossvalidation_status.get('status') == 'ok' else []) +
                    (deep_context_status.get('files', []) if deep_context_status and deep_context_status.get('status') == 'ok' else []) +
                    (table_usage_status.get('files', []) if table_usage_status and table_usage_status.get('status') == 'ok' else []) +
                    (owner_recovery_status.get('files', []) if owner_recovery_status and owner_recovery_status.get('status') == 'ok' else []) +
                    (owner_flow_status.get('files', []) if owner_flow_status and owner_flow_status.get('status') == 'ok' else []),
        'note': ('v0.12.2: TOML и DLL не изменяются; '
                 'выводы VT/BSim не гарантируют эквивалентность функций.')
    }
    if vt_report_copy:
        summary['outputs'].append(vt_report_copy.name)
    if bsim_status and bsim_status.get('mode') == 'auto_cached' and bsim_status.get('status') == 'ok':
        summary['outputs'].append(Path(bsim_status['result_copy']).name)
    if bsim_status and bsim_status.get('status') == 'ok' and db_path:
        summary['outputs'] += ['bsim_results.json', 'toml_audit.csv', 'toml_audit.json',
                               'rva_candidates_review.csv', 'rva_top_review.csv']
    atomic_json(out/'analysis_summary.json', summary)
    # v0.11.0 uses inventories already loaded in THIS run, never reruns Ghidra.
    phase(PHASES[30])
    if automatic_recovery_enabled and successful(adaptive_status) and successful(matching_status) and successful(joint_graph_status):
        try:
            summary['automatic_recovery']=run_automatic_recovery(
                out,known_inv,new_inv,progress=progress,cache_root=cache,
                project_paths={'known':k_project['project_dir'],'target':n_project['project_dir']})
            summary['outputs']+=summary['automatic_recovery']['files']
        except Exception as exc:
            summary['automatic_recovery']={'status':'failed','message':str(exc)}
            progress('v0.11.1: автоматический этап недоступен: '+str(exc))
    elif automatic_recovery_enabled:
        summary['automatic_recovery']={'status':'skipped','reason':'Matching/adaptive/joint graph stages unavailable'}
    else:
        summary['automatic_recovery']={'status':'skipped','reason':'Disabled'}
    # v0.15.8: complete the saved-evidence pipeline as part of ONE ordinary
    # analysis. Missing optional stages do not overwrite or fabricate RVA.
    phase(PHASES[31])
    summary['caller_first_v158']={'status':'SKIPPED_MISSING_PREREQUISITES' if late_pipeline_enabled else 'DISABLED'}
    summary['strategy_fusion_v158']={'status':'SKIPPED_MISSING_PREREQUISITES' if late_pipeline_enabled else 'DISABLED'}
    prerequisites=('automatic_recovery_review.json','table_crossvalidation_review.json',
                    'evidence_resolution_review.json','evidence_resolution_all_rivals.csv')
    if late_pipeline_enabled and successful(summary['automatic_recovery']) and successful(crossvalidation_status) and vt_source and all((out/name).is_file() for name in prerequisites):
        try:
            from app.analysis.caller_first import run_caller_first
            progress('v0.15.8: автоматически проверяю оставшиеся спорные RVA по вызывающим функциям...')
            caller_result=run_caller_first(out,cache_root=cache,ghidra_home=ghidra_home,
                vt_file=vt_source,known_inventory=known_inv_path,target_inventory=new_inv_path,progress=progress)
            summary['caller_first_v158']={'status':'OK','summary':caller_result}
        except Exception as exc:
            summary['caller_first_v158']={'status':'FAILED','error':str(exc)}
            progress('v0.15.8: Caller First пропущен после ошибки: '+str(exc))
        if successful(summary['caller_first_v158']) and (out/'caller_first_review.json').is_file():
            try:
                from app.analysis.strategy_fusion import run_strategy_fusion
                progress('v0.15.8: автоматически объединяю стратегии поиска RVA...')
                fusion_result=run_strategy_fusion(out)
                summary['strategy_fusion_v158']={'status':'OK','summary':fusion_result}
            except Exception as exc:
                summary['strategy_fusion_v158']={'status':'FAILED','error':str(exc)}
                progress('v0.15.8: Strategy Fusion недоступен: '+str(exc))
    atomic_json(out/'analysis_summary.json', summary)
    # v0.15.8: one-click targeted evidence chain (only for the seven
    # unresolved groups and their candidate RVAs; use SHA-validated caches).
    # A failed optional exporter never invalidates the completed base audit.
    phase(PHASES[32])
    stages=[('v0.15.0','app.ghidra.recovery_feature_export','app.analysis.multi_method_recovery'),
            ('v0.15.1','app.ghidra.provenance_export','app.analysis.provenance_matching'),
            ('v0.15.2','app.ghidra.deep_dataflow_export','app.analysis.deep_dataflow_matching'),
            ('v0.15.3','app.ghidra.interface_owner_export','app.analysis.interface_owner_matching'),
            ('v0.15.4','app.ghidra.extended_owner_export','app.analysis.extended_rva_verification')]
    stage_results={}
    from importlib import import_module
    blocked = not successful(summary['strategy_fusion_v158'])
    no_work = False
    pending_groups=[]
    if not blocked:
        try:
            from app.analysis.multi_method_recovery import PENDING,rva
            groups=json.loads((out/'strategy_fusion_review.json').read_text(encoding='utf-8'))['groups']
            pending_groups=[g for g in groups if g.get('status') in PENDING]
            no_work=not pending_groups
        except Exception as exc:
            blocked=True
            summary['strategy_fusion_v158']={'status':'FAILED','error':str(exc)}
    for label,exporter,analyzer in stages:
        if not late_pipeline_enabled:
            stage_results[label]={'status':'DISABLED'}
        elif blocked:
            stage_results[label]={'status':'BLOCKED','reason':'Earlier required stage unavailable'}
        elif no_work:
            stage_results[label]={'status':'NO_WORK','reason':'No unresolved candidate groups'}
        elif label in ('v0.15.3','v0.15.4') and not {0x61F6F0,0x72C7A0,0x82C680}.issubset({rva(g['source_rva']) for g in pending_groups}):
            stage_results[label]={'status':'NO_WORK','reason':'Specialized suite requires all three original pending groups; not applicable to this snapshot'}
        else:
            try:
                progress('Адресный этап '+label+' (кэш Ghidra)...')
                exp=import_module(exporter).run_export(out,ghidra_home,cache,progress=progress)
                data=exp.get('data_dir') or exp.get('folder')
                analysis=import_module(analyzer).run(out,features_dir=data)
                stage_results[label]={'status':'OK','summary':analysis}
            except Exception as exc:
                stage_results[label]={'status':'FAILED','error':str(exc)}
                blocked=True
                progress(label+' не выполнен: '+str(exc))
        summary['targeted_rva_v158']={'status':('DISABLED' if not late_pipeline_enabled else 'PARTIAL' if blocked else 'NO_WORK' if no_work else 'OK'),'stages':stage_results}
        atomic_json(out/'analysis_summary.json',summary)
    # v0.15.8 is part of the ordinary Analyze Two DLLs action, not another
    # manual diagnostic button. Save the status even on an export failure.
    phase(PHASES[33])
    if dispatch_enabled:
        try:
            from app.analysis.dispatch_resolver import run as run_dispatch
            progress('v0.15.8: ищу точный RVA Dispatch через Ghidra и имеющиеся VT-кандидаты...')
            dispatch_result=run_dispatch(ghidra_home,k_project,n_project,refs,
                           matching if matching_status and matching_status.get('status')=='ok' else {},
                           out,vt_source,progress)
            summary['dispatch_v158']={k:v for k,v in dispatch_result.items() if k not in ('candidate_details',)}
            summary['outputs'].append('dispatch_v158_review.json')
        except Exception as exc:
            summary['dispatch_v158']={'status':'FAILED','error':str(exc),'selected_rva':None}
            progress('v0.15.8: Dispatch остался неразрешённым: '+str(exc))
    else:
        summary['dispatch_v158']={'status':'DISABLED'}
    phase(PHASES[34])
    # Optional cached strategy report is only used when bound to the exact
    # source/target SHA. Missing late-stage reports never cause stale reuse.
    try:
        from app.reports.rva_final import build_plan,write_plan
        plan=build_plan(reference_toml,known,target,out)
        write_plan(plan)
        summary['final_rva_v158']=plan['summary']
        summary['outputs']+=['rva_final_v158_review.json','rva_final_v158_review.csv']
        progress('v0.15.8: TOML-предпросмотр: {}/{} адресов, блокирующих записей: {}. '
            'Экспорт — отдельной кнопкой.'.format(plan['summary']['mapped'],
                plan['summary']['total'],len(plan['summary']['blocking_sections'])))
    except Exception as exc:
        summary['final_rva_v158']={'status':'FAILED','message':str(exc)}
        progress('v0.15.8: предпросмотр TOML недоступен: '+str(exc))
    atomic_json(out/'analysis_summary.json', summary)
    phase(PHASES[35])
    # Interface TOML is prepared in the SAME ordinary Analyze Two DLLs run;
    # the user only picks the export format later. A failed pointer-table
    # verification never invalidates the 48-RVA ordinary analysis.
    try:
        from app.analysis.interface_toml import build_plan as build_interface_plan,write_plan as write_interface_plan
        interface_reference=interface_reference_toml
        if interface_reference:
            interface_plan=build_interface_plan(known,target,reference_toml,interface_reference,out,vt_source)
            write_interface_plan(interface_plan)
            summary['interface_toml_v159']=interface_plan['summary']
            summary['outputs']+=['interface_v159_review.json','interface_v159_review.csv']
            progress('v0.15.9: интерфейсы: {}/{} таблиц, {}/{} обёрток.'.format(
                    interface_plan['summary']['resolved_tables'],interface_plan['summary']['interfaces'],
                    interface_plan['summary']['mapped_methods'],interface_plan['summary']['methods']))
        else:
            summary['interface_toml_v159']={'status':'NEEDS_SOURCE_INTERFACE_TEMPLATE'}
            progress('v0.15.9: для этой исходной DLL нужен шаблон интерфейсного TOML.')
    except Exception as exc:
        summary['interface_toml_v159']={'status':'FAILED','message':str(exc)}
        progress('v0.15.9: новый формат TOML пока не готов: '+str(exc))
    atomic_json(out/'analysis_summary.json', summary)
    phase(PHASES[36])
    summary['pipeline']=completion(summary,selected,bool(vt_csv),bool(db_path or bsim_json))
    summary['outputs'].append('pipeline_status.json')
    atomic_json(out/'analysis_summary.json',summary)
    atomic_json(out/'pipeline_status.json',summary['pipeline'])
    progress('Статус этапов: '+str(summary['pipeline']['counts']))
    progress('Основной анализ готов; результаты: ' + str(out))
    return summary




def main():
    p = argparse.ArgumentParser(description=APP_NAME+' v'+APP_VERSION)
    p.add_argument('--version', action='version', version=APP_NAME+' v'+APP_VERSION)
    p.add_argument('--cli', action='store_true')
    p.add_argument('--grouped-results',action='store_true',help='Store CLI reports in grouped folders')
    p.add_argument('--experimental-v157',action='store_true',help='v0.15.7 read-only FileExists source-role and ABI audit')
    p.add_argument('--experimental-v157-export',action='store_true',help='Run read-only Ghidra ABI and incoming caller export')
    p.add_argument('--experimental-v156',action='store_true',help='v0.15.6 targeted decompiler RVA verification')
    p.add_argument('--experimental-v156-export',action='store_true',help='Run new read-only Ghidra decompilation first')
    p.add_argument('--experimental-v155',action='store_true',help='v0.15.5 five independent read-only verification modules')
    p.add_argument('--experimental-v155-refresh-owner',action='store_true',help='Run cached v154 owner Ghidra export before v155, requires Ghidra and cache')
    p.add_argument('--interface-toml',help='Source interface template for alternate export format')
    p.add_argument('--interface-preview',action='store_true',help='Review source/target interface vtables and wrappers')
    p.add_argument('--interface-save',help='New path for alternate interface TOML (requires --interface-approve)')
    p.add_argument('--interface-approve',action='store_true',help='Approve provisional interface RVA and copied metadata')
    p.add_argument('--final-v158-preview',action='store_true',help='Produce SHA-bound full RVA+sig preview')
    p.add_argument('--final-v158-save',help='Destination for complete preliminary TOML (requires --final-v158-approve)')
    p.add_argument('--final-v158-approve',action='store_true',help='Acknowledge that proposals remain provisional')
    p.add_argument('--experimental-v154',action='store_true',help='v0.15.4 read-only targeted verification ledger')
    p.add_argument('--experimental-v154-export',action='store_true',help='Export expanded owner references using cached Ghidra projects')
    p.add_argument('--experimental-v154-features-dir',help='Existing experimental_v154_data folder')
    p.add_argument('--experimental-v153',action='store_true',help='v0.15.3 interface owners + call-argument discrepancy audit')
    p.add_argument('--experimental-v153-export',action='store_true',help='Targeted read-only Ghidra interface owner export')
    p.add_argument('--experimental-v153-features-dir',help='Existing experimental_v153_data folder')
    p.add_argument('--experimental-v152',action='store_true',help='v0.15.2 read-only CALL/P-code/table checks')
    p.add_argument('--experimental-v152-export',action='store_true',help='Export v0.15.2 targeted Ghidra data; requires --ghidra and --cache-dir')
    p.add_argument('--experimental-v152-features-dir',help='Existing experimental_v152_data folder')
    p.add_argument('--experimental-v151',action='store_true',help='v0.15.1 targeted whole-CFG and table pointer checks (keeps v0.15.0 reports)')
    p.add_argument('--experimental-v151-export',action='store_true',help='Ghidra export of v0.15.1 targeted provenance (requires --ghidra and --cache-dir)')
    p.add_argument('--experimental-v151-features-dir',help='Existing experimental_v151_data folder')
    p.add_argument('--experimental-v150',action='store_true',help='Run five experimental RVA strategies offline')
    p.add_argument('--experimental-export',action='store_true',help='With --experimental-v150, export fresh Ghidra features from old projects (requires --ghidra and --cache-dir)')
    p.add_argument('--experimental-features-dir',help='Existing read-only Ghidra feature JSONL folder')
    p.add_argument('--strategy-fusion',action='store_true',help='v0.14.0 offline multi-strategy RVA fusion of saved v0.13.0 reports')
    p.add_argument('--fusion-ground-truth',help='Optional SHA256-pair-bound independently verified RVAs for post-hoc checks')
    p.add_argument('--caller-first',action='store_true',help='v0.13.0 caller-first RVA matching using VT CSV and SHA cache')
    p.add_argument('--caller-vt-csv',help='Explicit VT CSV file for caller-first comparison')
    p.add_argument('--caller-ground-truth',help='Optional SHA-bound independently verified RVA JSON (post-hoc only)')
    p.add_argument('--automatic-offline',action='store_true',
                   help='v0.12.0: reuse saved reports and cached full inventories')
    p.add_argument('--auto-focused',action='store_true',
                   help='With --automatic-offline, selectively re-export truncated features from saved Ghidra projects')
    p.add_argument('--auto-wrappers',action='store_true',
                   help='With --automatic-offline, inspect short RVA rivals using saved read-only Ghidra projects')
    p.add_argument('--auto-call-targets',action='store_true',
                   help='With --automatic-offline, investigate short function CALL sites using Ghidra')
    p.add_argument('--auto-flow',action='store_true',
                   help='With --automatic-offline, run bounded argument dataflow and direct-call-site Ghidra audit')
    p.add_argument('--auto-arguments',action='store_true',
                   help='With --automatic-offline, read-only entry-register prefix checks for tail-call rivals')
    p.add_argument('--auto-transfers',action='store_true',
                   help='With --automatic-offline, inspect JMP and register writes in short rivals')
    p.add_argument('--auto-ground-truth',
                   help='Optional independently verified RVA JSON for post-hoc evaluation only')
    p.add_argument('--no-late-pipeline',action='store_true',help='Disable Caller First, Strategy Fusion and targeted stages')
    p.add_argument('--no-dispatch',action='store_true',help='Disable Dispatch-specific verification')
    p.add_argument('--no-automatic-recovery',action='store_true',
                   help='Disable v0.11.1 automatic recovery in full analysis')
    p.add_argument('--owner-flow-rescore',action='store_true',
                   help='Recalculate P-code metrics from v0.10.15 validated cached JSONLs (no Ghidra)')
    p.add_argument('--owner-flow-cache-root',help='Optional relocated analysis_cache root containing SHA256/ghidra_.../owner_flow_exports')
    p.add_argument('--owner-flow-offline',action='store_true',help='Targeted owner P-code analysis from v0.10.14 cache')
    p.add_argument('--no-owner-flow',action='store_true',help='Disable owner flow in full run')
    p.add_argument('--owner-recovery-offline',action='store_true',help='Recover table owners from cached Ghidra inventories/XREFs')
    p.add_argument('--no-owner-recovery',action='store_true',help='Skip owner recovery in full analysis')
    p.add_argument('--table-usage-offline',action='store_true',help='Targeted static table XREF audit from saved v0.10.11-12 results')
    p.add_argument('--no-table-usage',action='store_true',help='Skip v0.10.13 table-use stage in full analysis')
    p.add_argument('--rva-export-preview', action='store_true', help='Verify target PE and generate proposal CSV')
    p.add_argument('--rva-export-approved', action='store_true', help='Export target TOML using signed pair-bound approval JSON')
    p.add_argument('--approvals-json', help='Manual approval file generated by the export reviewer')
    p.add_argument('--export-toml-path', help='Destination for approved TOML; must not already exist')
    p.add_argument('--audit', action='store_true')
    p.add_argument('--ghidra')
    p.add_argument('--known')
    p.add_argument('--new')
    p.add_argument('--reference-toml')
    p.add_argument('--db')
    p.add_argument('--bsim-json')
    p.add_argument('--out')
    p.add_argument('--cache-dir')
    p.add_argument('--location-hints', help='Optional manual JSON, cached automatically by known DLL SHA-256')
    p.add_argument('--no-auto-location', action='store_true', help='Disable automatic source location inspection')
    p.add_argument('--no-adaptive', action='store_true', help='Disable adaptive candidate review')
    p.add_argument('--no-structural-recovery', action='store_true', help='Disable conservative graph / zero-candidate scan')
    p.add_argument('--no-joint-graph', action='store_true', help='Disable joint graph review')
    p.add_argument('--no-global-consistency', action='store_true', help='Disable v0.10.7 global diagnostic stage')
    p.add_argument('--deep-context-offline', action='store_true',
                   help='Targeted P-code analysis from existing v0.10.11 results and Ghidra projects')
    p.add_argument('--no-deep-context', action='store_true', help='Disable v0.10.12 P-code stage')
    p.add_argument('--crossvalidation-offline', action='store_true', help='Recheck v0.10.11 from previous SHA-256 Ghidra cache and result folder')
    p.add_argument('--no-crossvalidation', action='store_true', help='Disable v0.10.11 run cross-validation')
    p.add_argument('--positional-offline', action='store_true', help='Recalculate positional analysis from HF2 JSON without Ghidra')
    p.add_argument('--table-family-json', help='Path to saved table_family_review.json for offline positional analysis')
    p.add_argument('--no-positional', action='store_true', help='Disable v0.10.10 positional diagnostics')
    p.add_argument('--no-table-family', action='store_true', help='Disable full pointer run comparison (HF2)')
    p.add_argument('--no-table-identity', action='store_true', help='Disable v0.10.9 pointer run identity review')
    p.add_argument('--no-usage-sites', action='store_true', help='Disable v0.10.8 Ghidra use-site export')
    p.add_argument('--global-offline', action='store_true', help='Recalculate v0.10.7 from saved joint and adaptive JSON, without Ghidra')
    p.add_argument('--joint-json', help='Existing joint_graph_review.json for --global-offline')
    p.add_argument('--adaptive-json', help='Existing adaptive_review.json for --global-offline')
    p.add_argument('--vt-csv', help='Optional Ghidra Version Tracking CSV')
    p.add_argument('--auto-vt', action='store_true', help='Create/cache VT pair via Ghidra Headless once')
    p.add_argument('--auto-bsim', action='store_true', help='Create/cache target H2 BSim DB and query TOML source RVAs')
    p.add_argument('--deep-cfg', action='store_true', help='Targeted read-only Ghidra CFG exports for ambiguous RVAs')
    p.add_argument('--call-xrefs', action='store_true', help='Read-only incoming/outgoing function XREFs for ambiguous RVAs')
    p.add_argument('--data-xrefs', action='store_true', help='Read-only pointer arrays and data references for ambiguous RVAs')
    p.add_argument('--table-alignment', action='store_true', help='Inspect union ambiguities, interior hints, and pointer-run families')
    p.add_argument('--local-alignment', action='store_true', help='Build local RVA map from VT CSV')
    p.add_argument('--interior-alignment', action='store_true', help='Check instruction windows at interior RVAs')
    p.add_argument('--local-offline', action='store_true', help='Run local RVA matching offline from saved matching_review.json and VT CSV')
    p.add_argument('--vt-apply', action='store_true', help='Apply VT review to an existing evidence_report.json (no Ghidra needed)')
    p.add_argument('--evidence-json', help='Existing v0.8/v0.8.1 evidence_report.json')
    p.add_argument('--quality-check', action='store_true',
                   help='Evaluate existing evidence using independent ground truth')
    p.add_argument('--matching-review', action='store_true',
                   help='Offline candidate union; optional --known-inventory and --target-inventory')
    p.add_argument('--matching-quality-check', action='store_true',
                   help='Compare baseline vs v0.9.4 using independent ground truth')
    p.add_argument('--matching-json', help='Existing matching_review.json for quality comparison')
    p.add_argument('--known-inventory', help='Existing source inventory JSONL (optional for offline)')
    p.add_argument('--target-inventory', help='Existing destination inventory JSONL (optional for offline)')
    p.add_argument('--ground-truth', help='JSON with independently verified target RVAs')
    p.add_argument('--sim', type=float, default=0.7)
    p.add_argument('--max-results', type=int, default=32)
    a = p.parse_args()
    if a.interface_preview or a.interface_save:
        if not all((a.known,a.new,a.reference_toml,a.out)):
            p.error('--interface-preview/save requires --known --new --reference-toml --out')
        from app.analysis.interface_toml import build_plan,write_plan,save_toml
        plan=build_plan(a.known,a.new,a.reference_toml,a.interface_toml,a.out,a.vt_csv)
        write_plan(plan)
        if a.interface_save:
            if not a.interface_approve:p.error('--interface-save requires --interface-approve')
            print(json.dumps(save_toml(plan,a.interface_save,approved=True),ensure_ascii=False,indent=2))
        else:print(json.dumps(plan['summary'],ensure_ascii=False,indent=2))
    elif a.final_v158_preview or a.final_v158_save:
        if not all((a.known,a.new,a.reference_toml,a.out)):
            p.error('--final-v158-preview/save requires --known --new --reference-toml --out')
        from app.reports.rva_final import build_plan,write_plan,save_full_toml
        plan=build_plan(a.reference_toml,a.known,a.new,a.out)
        write_plan(plan)
        if a.final_v158_save:
            if not a.final_v158_approve:
                p.error('--final-v158-save requires --final-v158-approve')
            print(json.dumps(save_full_toml(plan,a.final_v158_save,approved=True),indent=2,ensure_ascii=False))
        else:
            print(json.dumps(plan['summary'],indent=2,ensure_ascii=False))
    elif a.rva_export_preview or a.rva_export_approved:
        if not all((a.known,a.new,a.reference_toml,a.out)):
            p.error('RVA export requires --known --new --reference-toml --out')
        review=make_review(a.reference_toml,a.known,a.new,a.out)
        write_preview(review,a.out)
        if a.rva_export_approved:
            if not a.approvals_json or not a.export_toml_path:
                p.error('--rva-export-approved requires --approvals-json and --export-toml-path')
            approval=json.loads(Path(a.approvals_json).read_text(encoding='utf-8'))
            write_preview(review,a.out,approval.get('approved_sections', []))
            result=export_approved_toml(review,approval,a.reference_toml,a.export_toml_path)
            print(json.dumps(result,ensure_ascii=False,indent=2))
        else:
            print(json.dumps({'review':str(report_root(a.out)/'rva_export_review.csv'),
                              'rows':len(review['rows']),
                              'eligible':sum(x['eligible'] for x in review['rows']),
                              'pair_sha256':review['proposal_sha256']},ensure_ascii=False,indent=2))
    elif a.experimental_v157:
        if not a.out:p.error('--experimental-v157 requires --out')
        if a.experimental_v157_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v157-export requires --ghidra and --cache-dir')
            from app.ghidra.abi_origin_export import run_export
            print(json.dumps(run_export(a.out,a.ghidra,a.cache_dir),ensure_ascii=False,indent=2))
        from app.diagnostics.abi_origin_audit import run_all
        print(json.dumps(run_all(a.out),ensure_ascii=False,indent=2))
    elif a.experimental_v156:
        if not a.out:p.error('--experimental-v156 requires --out')
        if a.experimental_v156_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v156-export requires --ghidra and --cache-dir')
            from app.ghidra.targeted_decompiler_export import run_export
            print(json.dumps(run_export(a.out,a.ghidra,a.cache_dir),ensure_ascii=False,indent=2))
        from app.diagnostics.decompiler_audit import run_all
        print(json.dumps(run_all(a.out),ensure_ascii=False,indent=2))
    elif a.experimental_v155:
        if not a.out:p.error('--experimental-v155 requires --out')
        if a.experimental_v155_refresh_owner:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v155-refresh-owner requires --ghidra and --cache-dir')
            from app.ghidra.extended_owner_export import run_export
            run_export(a.out,a.ghidra,a.cache_dir)
        from app.diagnostics.independent_rva_audit import run_all
        print(json.dumps(run_all(a.out,progress=lambda message: print(message,file=sys.stderr)),ensure_ascii=False,indent=2))
    elif a.experimental_v154:
        if not a.out:p.error('--experimental-v154 requires --out')
        from app.analysis.extended_rva_verification import run as run_experiment
        data=a.experimental_v154_features_dir
        if a.experimental_v154_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v154-export requires --ghidra and --cache-dir')
            from app.ghidra.extended_owner_export import run_export
            data=run_export(a.out,a.ghidra,a.cache_dir)['folder']
        print(json.dumps(run_experiment(a.out,features_dir=data),ensure_ascii=False,indent=2))
    elif a.experimental_v153:
        if not a.out:p.error('--experimental-v153 requires --out')
        from app.analysis.interface_owner_matching import run as run_experiment
        data=a.experimental_v153_features_dir
        if a.experimental_v153_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v153-export requires --ghidra and --cache-dir')
            from app.ghidra.interface_owner_export import run_export
            data=run_export(a.out,a.ghidra,a.cache_dir)['folder']
        print(json.dumps(run_experiment(a.out,features_dir=data),ensure_ascii=False,indent=2))
    elif a.experimental_v152:
        if not a.out:p.error('--experimental-v152 requires --out')
        from app.analysis.deep_dataflow_matching import run as run_experiment
        data=a.experimental_v152_features_dir
        if a.experimental_v152_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v152-export requires --ghidra and --cache-dir')
            from app.ghidra.deep_dataflow_export import run_export
            data=run_export(a.out,a.ghidra,a.cache_dir)['folder']
        print(json.dumps(run_experiment(a.out,features_dir=data),ensure_ascii=False,indent=2))
    elif a.experimental_v151:
        if not a.out:p.error('--experimental-v151 requires --out')
        from app.analysis.provenance_matching import run as run_experiment
        data_folder=a.experimental_v151_features_dir
        if a.experimental_v151_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-v151-export needs --ghidra and --cache-dir')
            from app.ghidra.provenance_export import run_export
            data_folder=run_export(a.out,a.ghidra,a.cache_dir)['folder']
        print(json.dumps(run_experiment(a.out,features_dir=data_folder),ensure_ascii=False,indent=2))
    elif a.experimental_v150:
        if not a.out:p.error('--experimental-v150 requires --out')
        from app.analysis.multi_method_recovery import run as run_experiment
        feature_folder=a.experimental_features_dir
        if a.experimental_export:
            if not a.ghidra or not a.cache_dir:
                p.error('--experimental-export requires --ghidra and --cache-dir')
            from app.ghidra.recovery_feature_export import run_export
            feature_folder=run_export(a.out,a.ghidra,a.cache_dir)['data_dir']
        print(json.dumps(run_experiment(a.out,features_dir=feature_folder),ensure_ascii=False,indent=2))
    elif a.strategy_fusion:
        if not a.out:p.error('--strategy-fusion requires --out')
        from app.analysis.strategy_fusion import run_strategy_fusion
        print(json.dumps(run_strategy_fusion(a.out,verified_file=a.fusion_ground_truth),ensure_ascii=False,indent=2))
    elif a.caller_first:
        if not a.out:p.error('--caller-first requires --out')
        from app.analysis.caller_first import run_caller_first
        result=run_caller_first(a.out,cache_root=a.cache_dir,ghidra_home=a.ghidra,
             vt_file=a.caller_vt_csv,known_inventory=a.known_inventory,target_inventory=a.target_inventory,
             ground_truth_file=a.caller_ground_truth)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    elif a.automatic_offline:
        if not a.out:p.error('--automatic-offline requires --out')
        if (a.auto_focused or a.auto_wrappers or a.auto_call_targets or a.auto_transfers or a.auto_arguments or a.auto_flow) and (not a.ghidra or not a.cache_dir):
            p.error('--auto-focused and --auto-wrappers require --ghidra and --cache-dir')
        result=run_automatic_recovery(a.out,inventory_paths=(a.known_inventory,a.target_inventory),
            cache_root=a.cache_dir,ground_truth_file=a.auto_ground_truth,
            focused_ghidra=a.ghidra if a.auto_focused else None,
            wrapper_ghidra=a.ghidra if a.auto_wrappers else None,
            call_ghidra=a.ghidra if a.auto_call_targets else None,
            transfer_ghidra=a.ghidra if a.auto_transfers else None,
            argument_ghidra=a.ghidra if a.auto_arguments else None,
            flow_ghidra=a.ghidra if a.auto_flow else None)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    elif a.owner_flow_rescore:
        if not a.out:p.error('--owner-flow-rescore requires --out')
        result=rescore_owner_flow_from_cache(a.out,cache_root=a.owner_flow_cache_root)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.owner_flow_offline:
        if not (a.ghidra and a.out):p.error('--owner-flow-offline requires --ghidra --out')
        result=rerun_owner_flow(a.ghidra,a.out)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.owner_recovery_offline:
        if not (a.ghidra and a.out): p.error('--owner-recovery-offline requires --ghidra --out')
        result=rerun_owner_recovery(a.ghidra,a.out)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.table_usage_offline:
        if not (a.ghidra and a.out): p.error('--table-usage-offline requires --ghidra --out')
        result=rerun_table_usage_from_previous_results(a.ghidra,a.out)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.deep_context_offline:
        if not (a.ghidra and a.out): p.error('--deep-context-offline requires --ghidra --out')
        result=rerun_deep_from_previous_results(a.ghidra,a.out)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.crossvalidation_offline:
        if not (a.ghidra and a.out):p.error('--crossvalidation-offline requires --ghidra --out')
        result=rerun_from_previous_results(a.ghidra,a.out)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.positional_offline:
        if not all((a.table_family_json,a.out)):
            p.error('--positional-offline requires --table-family-json and --out')
        result=run_positional_report(a.out,a.table_family_json)
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.global_offline:
        if not all((a.joint_json,a.adaptive_json,a.out)):
            p.error('--global-offline requires --joint-json --adaptive-json --out')
        joint=json.loads(Path(a.joint_json).read_text(encoding='utf-8'))
        adaptive=json.loads(Path(a.adaptive_json).read_text(encoding='utf-8'))
        stats=run_global_consistency(joint,adaptive,a.out)
        print(json.dumps(stats,indent=2,ensure_ascii=False))
    elif a.local_offline:
        if not all((a.matching_json, a.vt_csv, a.known, a.new, a.out)):
            p.error('--local-offline requires --matching-json --vt-csv --known --new --out')
        m=json.loads(Path(a.matching_json).read_text(encoding='utf-8'))
        result=run_local_review(m,a.vt_csv,a.out,md5_file(a.known),md5_file(a.new),
                                location_hints=load_location_hints(a.location_hints),
                                known_sha256=sha256(a.known),target_sha256=sha256(a.new))
        print(json.dumps(result,indent=2,ensure_ascii=False))
    elif a.matching_review:
        if not all((a.evidence_json, a.out)):
            p.error('--matching-review requires --evidence-json and --out')
        if bool(a.known_inventory) != bool(a.target_inventory):
            p.error('For inventory-aware matching, provide BOTH inventory JSONL files')
        evidence = json.loads(Path(a.evidence_json).read_text(encoding='utf-8'))
        from app.core.cache_engine import load_inventory
        rows_known = load_inventory(a.known_inventory) if a.known_inventory else None
        rows_target = load_inventory(a.target_inventory) if a.target_inventory else None
        result = build_matching_review(evidence, rows_known, rows_target)
        print(json.dumps(write_matching_review(a.out, result), indent=2, ensure_ascii=False))
    elif a.matching_quality_check:
        if not all((a.evidence_json, a.matching_json, a.ground_truth, a.out)):
            p.error('--matching-quality-check requires --evidence-json --matching-json --ground-truth --out')
        from app.diagnostics.matching_quality import save_matching_quality
        result = save_matching_quality(a.evidence_json, a.matching_json, a.ground_truth, a.out)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif a.quality_check:
        if not all((a.evidence_json, a.ground_truth, a.out)):
            p.error('--quality-check requires --evidence-json --ground-truth --out')
        from app.diagnostics.quality_metrics import save_quality
        result = save_quality(a.evidence_json, a.ground_truth, a.out)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif a.vt_apply:
        if not all((a.vt_csv, a.evidence_json, a.known, a.new, a.out)):
            p.error('--vt-apply requires --vt-csv --evidence-json --known --new --out')
        dest = report_root(a.out).expanduser().resolve() / 'vt_review'
        dest.mkdir(parents=True, exist_ok=True)
        original = json.loads(Path(a.evidence_json).read_text(encoding='utf-8'))
        mappings, metrics = load_vt_csv(a.vt_csv, md5_file(a.known), md5_file(a.new))
        evidence = annotate_vt(original, mappings, metrics)
        annotate_global_conflicts(evidence)
        write_evidence(dest/'evidence_report.json', dest/'evidence_report.csv', evidence)
        print(json.dumps({'vt_review_dir': str(dest), 'vt_summary': evidence['vt_summary'],
                          'counts': evidence['counts']}, ensure_ascii=False, indent=2))
    elif a.audit:
        if not all((a.reference_toml, a.bsim_json, a.out)):
            p.error('--audit requires --reference-toml --bsim-json --out')
        result = build_reference_audit(a.bsim_json, a.reference_toml, a.out)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    elif a.cli:
        if not all((a.ghidra, a.known, a.new, a.reference_toml, a.out)):
            p.error('--cli requires --ghidra --known --new --reference-toml --out')
        result = run_pair(a.ghidra, a.known, a.new, a.reference_toml, a.out,
                          a.cache_dir, a.db, a.sim, a.max_results, location_hints_file=a.location_hints,
                          vt_csv=a.vt_csv, auto_vt=a.auto_vt, bsim_json=a.bsim_json,
                          auto_bsim=a.auto_bsim, deep_cfg_enabled=a.deep_cfg, xref_enabled=a.call_xrefs,
                          data_xrefs_enabled=a.data_xrefs, table_alignment_enabled=a.table_alignment,
                          local_alignment_enabled=a.local_alignment,
                          interior_enabled=a.interior_alignment,
                          auto_location_enabled=not a.no_auto_location,
                          adaptive_enabled=not a.no_adaptive,
                          structural_recovery_enabled=not a.no_structural_recovery,
                          joint_graph_enabled=not a.no_joint_graph,
                          global_consistency_enabled=not a.no_global_consistency,
                          usage_enabled=not a.no_usage_sites,
                          identity_enabled=not a.no_table_identity,
                          family_enabled=not a.no_table_family,
                          positional_enabled=not a.no_positional,
                          crossvalidation_enabled=not a.no_crossvalidation,
                          deep_context_enabled=not a.no_deep_context,
                          table_usage_enabled=not a.no_table_usage,
                          owner_recovery_enabled=not a.no_owner_recovery,
                          owner_flow_enabled=not a.no_owner_flow,
                          automatic_recovery_enabled=not a.no_automatic_recovery,
                          interface_reference_toml=a.interface_toml,late_pipeline_enabled=not a.no_late_pipeline,dispatch_enabled=not a.no_dispatch,grouped_results=a.grouped_results)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        from app.ui.qt_main import main as qt_main
        return qt_main()


if __name__ == '__main__':
    main()
