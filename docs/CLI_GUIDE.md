# RVATrace — руководство CLI

Консольный интерфейс анализа, экспорта и управления кэшем. Использует тот же запрос, механизм запуска, алгоритмы, блокировки и структуру результатов, что и GUI. Не импортирует PySide6. Анализ и экспорт не читают и не изменяют `qt_settings.json`; все команды кэша читают локальные настройки только для защиты путей.

## Запуск

Для готовой сборки не требуется устанавливать Python или Qt. Нужна совместимая Ghidra с JDK (локальная или внешняя). Откройте CMD в папке RVATrace. При запуске из другого каталога укажите полный путь к EXE; относительные аргументы считаются от текущего каталога. В PowerShell используйте `./RVATrace-CLI.exe` или `& 'C:\путь\RVATrace-CLI.exe'`. Ниже примеры для CMD (символ `^` переносит команду на следующую строку).

```bat
RVATrace-CLI.exe --help
RVATrace-CLI.exe --version
RVATrace-CLI.exe analyze --help
RVATrace-CLI.exe batch --help
RVATrace-CLI.exe analyze --list-algorithms
```

## Одна пара

```bat
RVATrace-CLI.exe analyze --known "old.dll" --target "new.dll" --reference "old.toml" --ghidra "C:\Ghidra"
```

С интерфейсным шаблоном и общим кэшем:

```bat
RVATrace-CLI.exe analyze ^
  --known "old.dll" ^
  --target "new.dll" ^
  --reference "old.toml" ^
  --interface-reference "interfaces.toml" ^
  --ghidra "C:\Ghidra" ^
  --cache "D:\RVATrace\analysis_cache" ^
  --output "./results" ^
  --verbose
```

При несовпадении архитектур PE (например, x86 и x64) или выборе интерфейсного шаблона для файлов, отличных от x64, CLI покажет предупреждение. В интерактивном режиме нужно подтвердить его ответом «да» / `y` (по умолчанию — отказ). В автоматическом или `--json` режиме укажите `--allow-architecture-mismatch` только при намеренном сравнении таких файлов. Это разрешает запуск, но не отменяет ограничения интерфейсного экспорта и не гарантирует правильность найденных RVA. Повреждённый PE отклоняется до старта Ghidra. Флаг доступен в обеих командах анализа; он не сохраняется в настройках.

Реальные пути надо подставить самостоятельно. `--output` — базовый каталог, внутри которого создаётся новая папка результата с хешами DLL и датой, как в GUI. `--cache` — существующий или новый корень кэша, а не каталог отдельной DLL.

## Две пары

```bat
RVATrace-CLI.exe batch ^
  --client-known "old\steamclient64.dll" ^
  --client-target "new\steamclient64.dll" ^
  --client-reference "client.toml" ^
  --client-interface-reference "ipc.toml" ^
  --ui-known "old\steamui.dll" ^
  --ui-target "new\steamui.dll" ^
  --ui-reference "ui.toml" ^
  --ghidra "C:\Ghidra" ^
  --cache "D:\RVATrace\analysis_cache"
```

Порядок: SteamClient, затем SteamUI. Для обеих пар поддерживаются одинаковые необязательные поля с префиксом `--client-` / `--ui-`.

## JSON-конфигурация

Сохрани, например, `batch.json` в удобной папке (это пример; замени пути):

```json
{
  "command": "batch",
  "client_known": "old/steamclient64.dll",
  "client_target": "new/steamclient64.dll",
  "client_reference": "client.toml",
  "client_interface_reference": "ipc.toml",
  "ui_known": "old/steamui.dll",
  "ui_target": "new/steamui.dll",
  "ui_reference": "ui.toml",
  "ghidra": "C:/Ghidra",
  "cache": "analysis_cache",
  "output": "results_batch",
  "enable": [],
  "disable": [],
  "log": "normal"
}
```

```bat
RVATrace-CLI.exe batch --config batch.json
RVATrace-CLI.exe batch --config batch.json --verbose --cache "D:\RVATrace\analysis_cache"
```

Для `analyze` используются `known`, `target`, `reference`, `interface_reference` без префиксов. Имена остальных ключей соответствуют флагам с заменой дефисов на подчёркивания. `command` необязателен, но если задан, должен совпасть с командой запуска. Неизвестные ключи и неверные типы отклоняются. Необязательные пути можно не указывать вовсе.

Явные пути командной строки и стандартные пути разрешаются относительно текущего каталога консоли. Пути из JSON — относительно папки самого JSON. Флаги имеют приоритет над JSON. Путь Ghidra также можно задать через `GHIDRA_HOME`.

## Алгоритмы и журнал

Стандартный набор тот же, что в GUI: из 25 опций включены 24; исключение — `interior_alignment`. Можно повторять `--enable` и `--disable` с идентификаторами из `--list-algorithms`:

```bat
RVATrace-CLI.exe analyze --config single.json --enable interior_alignment --disable auto_bsim
```

Зависимости алгоритмов не меняются: отключение обязательной предпосылки может приводить к пропущенным этапам. Для одинаковых результатов GUI и CLI должны использовать одинаковые настройки алгоритмов и входные файлы.

Необязательные внешние данные: `--hints` (JSON), `--vt` (CSV), `--bsim-db` (DB), `--bsim-json` (JSON). Без явного интерфейсного TOML анализ интерфейсов штатно пропускается. Путь к отсутствующему явно указанному входному файлу считается ошибкой.

Журнал: обычный (по умолчанию), `--verbose` (подробный), `--quiet` (минимальный), `--normal` (явный обычный). Итог и путь результата выводятся в stdout, журналы адаптера и ошибки в stderr. Полный execution.log сохраняется в результате даже в quiet-режиме. В режиме --json stdout содержит только JSON Lines (см. ниже).

## Экспорт

Автоматический экспорт после успешно завершённого анализа:

```bat
RVATrace-CLI.exe analyze --config single.json --export both
RVATrace-CLI.exe batch --config batch.json --export both
```

`--export none` — только анализ (по умолчанию); `functions` — RVA/SIG функций; `interfaces` — интерфейсы; `both` — оба. Это те же типы экспорта, что в GUI. `both` пропускает интерфейсы, если исходный интерфейсный TOML не был задан и сохранённый отчёт подтверждает его отсутствие. Запрошенный, но небезопасный или отсутствующий план считается ошибкой, а не успешным экспортом. При `interfaces` без доступных интерфейсов возвращается 5. При FAILED/PARTIAL/CANCELLED автоматический экспорт не запускается. В JSON-конфигурации можно задать `"export": "both"` и `"overwrite": false`; флаги имеют приоритет. `--overwrite` разрешает заменять существующие файлы, `--no-overwrite` (для analyze/batch) отменяет разрешение из конфигурации; без него уже существующие TOML или JSON не перезаписываются.

Повторный экспорт без нового анализа:

```bat
RVATrace-CLI.exe export --result "results\result_..." --format both
RVATrace-CLI.exe export --result "results_batch\batch_..." --format both --overwrite
```

CLI автоматически определяет тип папки. Путь должен указывать на конкретный запуск, не общий каталог результатов. Используются записанные исходные пути. Если исходники перемещены, можно указать запасные `--known`, `--target`, `--reference`, `--interface-reference` (для двойного анализа `--client-...`, `--ui-...`). Сохранённые SHA-256 и план предложения проверяются перед записью. `--allow-partial` явно разрешает безопасные планы завершённого неполного анализа; остановленные, не начатые или упавшие пары не экспортируются. Проверка всех запрошенных форматов предшествует записи; при ошибке отдельных операций уже записанные успешные файлы могут остаться. Ctrl+C во время экспорта прекращает следующие операции, текущая запись завершается штатно.

Файлы сохраняются как в GUI: `pattern/<SHA256>.toml` и `.export.json`, интерфейсы в `pattern/ipc/`. Для batch используется общая папка запуска, коллизии хешей обрабатываются штатным экспортёром. Код 5 означает, что запрошенный экспорт не выполнен полностью, даже если анализ успешен. Исходные DLL и TOML не перезаписываются.

## Управление кэшем

```bat
RVATrace-CLI.exe cache list --cache "D:\RVATrace\analysis_cache"
RVATrace-CLI.exe cache info --cache "D:\RVATrace\analysis_cache"
RVATrace-CLI.exe cache verify --cache "D:\RVATrace\analysis_cache"
RVATrace-CLI.exe cache remove --cache "D:\RVATrace\analysis_cache" "ID-из-cache-list"
RVATrace-CLI.exe cache remove --cache "D:\RVATrace\analysis_cache" "ID-из-cache-list" --yes
RVATrace-CLI.exe cache clear --cache "D:\RVATrace\analysis_cache"
RVATrace-CLI.exe cache clear --cache "D:\RVATrace\analysis_cache" --yes
```

`--cache` указывается после подкоманды; по умолчанию `./analysis_cache` относительно cwd. ID — точный относительный путь записи из `cache list` (не полный путь). Можно передать несколько ID. `info` показывает общий размер, число DLL, записей и свободное место. `verify` проверяет структуру, маркеры готовности и признаки блокировки, но не пересчитывает содержимое всех файлов и не запускает Ghidra.

Без `--yes` команды удаления только показывают список и объём. `clear` удаляет только распознанные разрешённые записи, а не весь каталог. Неизвестные данные, ручные уточнения, исходники, ссылки, заблокированные и пересекающиеся с защищёнными путями записи остаются. Дополнительные пользовательские файлы можно защитить с `--protect PATH` (повторяется). Используется общая блокировка операций GUI/CLI и повторная проверка снимка перед удалением. Закрой внешние инструменты и старые копии приложения, которые могут работать с тем же кэшем и не использовать блокировку. Для одинаковой оценки доступности удаления во всех командах кэша CLI читает `qt_settings.json`, не изменяя его. Состояние других установок, внешних конфигураций и несохранённых полей GUI не известно; используй `--protect` при необходимости. Проверки кэша лучше выполнять на его копии.

## Коды завершения

| Код | Значение |
|---|---|
| 0 | Успешное выполнение |
| 1 | FAILED / внутренняя ошибка анализа / занята блокировка анализа |
| 2 | Некорректные параметры или JSON-конфигурация |
| 3 | Ошибка предварительной проверки входных файлов/Ghidra |
| 4 | Статус ядра PARTIAL или mapped < total в итоговом плане RVA |
| 5 | Ошибка, блокировка или отказ от перезаписи при экспорте |
| 6 | Ошибка операции кэша (включая неподтверждённые записи при verify) |
| 130 | CANCELLED / прерывание |

В CMD сразу после запуска `echo %ERRORLEVEL%`, в PowerShell `$LASTEXITCODE`. Ctrl+C запрашивает кооперативную остановку через механизм ядра. Не запускай GUI-анализ и CLI-анализ одновременно: используется прежняя общая блокировка операций.

## Интеграция с другими программами

Обычный режим по-прежнему текстовый. Для машинного режима добавь `--json` к любой команде (перед командой или после неё):

```bat
RVATrace-CLI.exe batch --config batch.json --export both --json > events.jsonl 2> analysis.log
echo %ERRORLEVEL%
RVATrace-CLI.exe cache info --json
RVATrace-CLI.exe --version --json
```

stdout — JSON Lines: один JSON-объект на строку, немедленный flush. stderr — текст, журналы, ошибки и справка. Unicode в JSON экранируется стандартным способом (`\u...`); JSON-парсер восстанавливает текст. Файл конфигурации анализа и JSON-события — разные вещи. `--json` является флагом запуска, не ключом конфигурации.

Каждое событие содержит `schema_version: 1`, `sequence` (начиная с 1), `event`. Клиентам следует игнорировать неизвестные поля и события. Событие `completed` выдаётся последним один раз при штатном завершении, в том числе при ошибке аргументов. Его `exit_code` совпадает с кодом процесса, `status` — success / error / invalid_parameters / invalid_input / partial / export_error / cache_error / cancelled. При принудительном завершении процесса, аварии ОС или закрытии канала stdout терминальное событие не гарантируется; проверяй также код процесса.

| Событие | Дополнительные поля |
|---|---|
| started | command, version |
| result_folder | path |
| progress | pair, phase, completed_phases, total_phases, percent, detail, detail_fraction |
| pair_status | pair, status, description (batch) |
| analysis_completed | status (ядра), exit_code (анализа), folder, pairs, error |
| export_started | folder, format |
| export_completed | status, exit_code, files (абсолютные пути TOML и JSON), outcomes, skipped |
| cache_summary | action, root, entries, libraries, size_bytes, free_bytes, deletable |
| cache_entry | id, category, kind, size_bytes, status, deletable |
| cache_selection | ids, size_bytes, dry_run |
| cache_removed | ids, errors |
| warning / error | message, возможны operation и exit_code |
| cancel_requested | Запрошена кооперативная отмена анализа |
| algorithms | options (словарь алгоритмов и стандартных состояний) |
| version | name, version |
| completed | status, exit_code, version |

`progress.percent` — доля пройденных фаз анализа (в batch общая для обеих пар), не оценка времени. `detail_fraction` — доля внутреннего шага, если ядро её предоставляет, иначе null. 100% фаз не гарантирует успешное сопоставление или экспорт. `pairs` содержит отдельный объект для single либо steamclient и steamui, со статусом, папкой, `rva` (mapped, total, nonunique_signatures, safe_to_write) и `interfaces` (status, resolved_tables, interfaces, mapped_methods, methods, safe_to_write). Неизвестные значения — null, не нули. Если ядро вернуло OK, но в итоговом плане mapped < total, CLI возвращает 4 и не запускает автоэкспорт. Ошибки экспорта могут следовать после успешного analysis_completed: ориентируйся на completed и exit_code. Для ошибки до окончания операции возможен error вместо export_completed. Планы остаются предварительными; 0 не является гарантией уникальности всех сигнатур.

Пример интеграции с внешней программой на Python (Python нужен только этой внешней программе; stderr наследуется):

```python
import json
import subprocess

with subprocess.Popen(
    [r"C:\RVATrace\RVATrace-CLI.exe", "batch",
     "--config", r"C:\work\batch.json", "--export", "both", "--json"],
    stdout=subprocess.PIPE, text=True, encoding="utf-8"
) as process:
    for line in process.stdout:
        event = json.loads(line)
        if event["event"] == "progress":
            print(event["percent"], event["phase"])
        elif event["event"] == "export_completed":
            print(event["files"])
    code = process.wait()
print("Код завершения:", code)
```

Для автоматизации вызывайте RVATrace-CLI.exe напрямую. Ctrl+C запрашивает штатную остановку. Принудительное убийство процесса не равнозначно кооперативной остановке. Если перенаправляешь оба потока через PIPE, читай их одновременно.

## Проверки и переопределение параметров

- Длинные флаги принимаются только полностью: `--yes`, а не `--y`; `--json`, а не `--j`. Опечатки дают код 2. Справка `-h` по-прежнему работает.
- Перед запуском анализатора проверяются PE-заголовки обеих DLL, основной и интерфейсный TOML штатными парсерами, JSON подсказок и структура BSim JSON. Это предварительная проверка, не полная проверка каждого байта PE или идентичности/достоверности BSim-сопоставлений; последние проверяются ядром как раньше. Ошибка входных файлов даёт код 3.
- Конфигурация отклоняет повторяющиеся ключи и невалидные JSON-константы. Необязательные пути `interface_reference`, `hints`, `vt`, `bsim_db`, `bsim_json` (и их варианты для batch) могут быть `null`: это означает, что файл не задан. `--normal` и `--no-overwrite` позволяют отменить соответствующие значения из конфигурации.
- В папке `configs/` есть полные примеры `single.example.json`, `batch.example.json`. Скопируй пример в той же папке в `single.json` или `batch.json`, замени пути на реальные. Относительные пути примеров считаются от `configs/`. `null` при необходимости замени строкой пути. По умолчанию в примерах экспорт `both` без перезаписи.

```bat
RVATrace-CLI.exe analyze --config configs\single.json
RVATrace-CLI.exe batch --config configs\batch.json --normal --no-overwrite
```

- В JSON-статистике пары, которая не стартовала или папка которой отсутствует, `folder` равен `null`. Версия протокола остаётся 1.
- Исторический экспорт отклоняет существующий повреждённый или некорректный `batch_summary.json`. Старые папки, где этого файла нет, по-прежнему проверяются по содержимому пар и безопасным планам экспорта.
- Все команды `cache` используют одинаковую оценку защищённых путей из локальных настроек GUI и дополнительных `--protect PATH`. Например `cache list --protect "D:\my\file.db"`. Если настройки повреждены, команда завершится с кодом 6, вместо того чтобы выдавать неверные разрешения. Настройки не изменяются.

## Ограничения

CLI не предоставляет параметров `--threads` и `--memory`. Они также не являются пользовательскими настройками текущего GUI.

## Локальные зависимости и эталоны

При отсутствии явного пути Ghidra используется GHIDRA_HOME, затем dependencies/ghidra рядом с программой. Для batch допускается не указывать известную DLL и TOML пары: если оба отсутствуют, программа ищет их в reference/dll и reference/toml по SHA-256 известной DLL. Явные параметры имеют приоритет; интерфейсный TOML подбирается из reference/toml/ipc. Подробности в GETTING_STARTED.md.
