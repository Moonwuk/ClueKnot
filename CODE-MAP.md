# Карта кода ClueKnot

Сначала определите, **какой процесс наблюдает пользователь**. Главный сервер, очередь заметок и читатель сводок принадлежат одному Python-пакету, но у них разные команды, состояния и права.

[Архитектура и решения P0](docs/ARCHITECTURE_V2.md) · [План развития архитектуры V3](docs/ARCHITECTURE_V3_ROADMAP.md) · [Все Python-файлы](docs/CODE_INVENTORY.md) · [Пользовательская инструкция](README.ru.md) · [Исторические планы по слоям](roadmaps/README.md)

## С какой функции начинается работа

Источником списка установленных команд служит секция `[project.scripts]` в [pyproject.toml](pyproject.toml). Ссылки на символы ведут в файл с их определением. Ищите имя из ссылки, чтобы перейти к коду в своей версии.

| Команда | Точка входа | Что происходит дальше |
|---|---|---|
| `clueknot` | [`main`](moonmcp/diagnostics.py) | Локальная диагностика. Команды `clueknot` и `moonmcp` разделяют обработчики `doctor`, `validate-config` и `ci-status`. Без аргументов `clueknot` показывает справку. |
| `clueknot ci-status` | [`evaluate`](moonmcp/ci_status.py) | Считывает снимок CI из stdin и вычисляет полноту и результат. [Формат данных](docs/LOCAL_CHECK_STATUS.md). |
| `moonmcp` | [`main`](moonmcp/__main__.py) | Без подкоманды вызывает [`run`](moonmcp/server.py) и обслуживает MCP по stdio. `python -m moonmcp` приводит в тот же файл. Ветви CLI для списка и вызова используют реестр SDK. |
| `moonmcp doctor` | [`run`](moonmcp/doctor.py) | Показывает идентификатор сборки и локальные установки. По запросу ведёт историю обновлений. |
| `clueknot dashboard` | [CLI](moonmcp/dashboard/__init__.py), [HTTP](moonmcp/dashboard/server.py) | [Чтение метаданных](moonmcp/dashboard/ledger.py), [архивы и агрегаты](moonmcp/dashboard/storage.py), [панель](moonmcp/dashboard/ui.js) и [инструкция](docs/DASHBOARD.md). |
| `moonmcp-journal` | [`main`](moonmcp/insights.py) | Ветви `export`, `serve`, `retention` и `federate`. Ветвь чтения сводок других процессов не открывает локальный журнал. |
| `moonmcp-notes` | [`main`](moonmcp/note_jobs.py) | Команды владельца управляют локальной очередью. `work` обрабатывает готовые пакеты, `publish` обслуживает снимок завершённого пакета. |
| `python -m moonmcp.safeguard` | [`main`](moonmcp/safeguard.py) | Локальные команды владельца для диагностики, холодного копирования, восстановления и сверки аудита. [Порядок работы](docs/SECURITY_ROADMAP.md) и [проверки](docs/SECURITY_INVARIANTS.md) |

У `moonmcp-journal federate --section … --stdio` отдельный MCP-сервер. Его [`Federation`](moonmcp/reader_federation.py) объявляет только `summary_sources` и `summary_read`. Если в клиенте видно два инструмента вместо основного каталога, сначала проверьте, какую команду запускает клиент.

## Где искать поведение

| Вопрос | Откуда начать | Где проверить |
|---|---|---|
| Где настроить журнал и права? | [Шаблон](clueknot.toml), [перенос](moonmcp/config_draft.py), [чтение при запуске](moonmcp/owner_config.py) | [Проверки TOML](tests/test_owner_config.py) |
| Какие настройки реально попали в процесс? | [`load_settings`](moonmcp/config.py) и [`validate_config`](moonmcp/config.py). Главный сервер лениво создаёт [`AppContext`](moonmcp/context.py) через [`get_context`](moonmcp/server.py). | [Конфигурация](tests/test_config_audit.py), [состояние журнала](tests/test_journal_safety.py) |
| Что зарегистрировано и что увидел клиент? | [`assemble`](moonmcp/families/composition.py) объединяет регистрации с определениями в [server.py](moonmcp/server.py). [`finalize_visibility`](moonmcp/visibility.py) закрывает регистрацию, сверяет имена до и после фильтрации и формирует компактный список. [`MoonMCPFastMCP`](moonmcp/sdk.py) отклоняет поздние регистрации и проверяет видимость при выдаче и вызове. | [Семейства](tests/test_family_registration.py), [профиль](tests/test_profile_finalization.py), [SDK](tests/test_sdk_adapter.py) |
| Как разделены локальные журналы? | [`journal_application`](moonmcp/families/journal.py) собирает встроенный журнал без импорта основного сервера. [`journal_context`](moonmcp/journal_state.py) связывает чтение и [счётчики](moonmcp/usage.py) с одним каталогом. [`ContextOwner`](moonmcp/journal_state.py) открывает базы при первом чтении и закрывает четыре соединения при завершении. | [Открытие, изоляция и очистка](tests/test_journal_lifetime.py) |
| Где определены форматы данных? | [`to_dict`](moonmcp/serialization.py) преобразует записи и контейнеры. [`outcome`](moonmcp/result_status.py) читает статус. Прежние импорты из `context` и `outcomes` сохранены. | [Типы и прежние импорты](tests/test_document_contract.py) |
| Кто читает журнал и формирует CSV? | [`JournalRegistration`](moonmcp/families/journal.py) привязывает читателей к приложению. [Семейство отчётности](moonmcp/families/reporting.py) выбирает данные. Обе версии CSV формирует [`render_findings_csv`](moonmcp/report/csv_export.py). | [Изоляция и перезапуск](tests/test_family_registration.py), [конфиденциальность экспорта](tests/test_report_privacy.py) |
| Откуда взялись группа, описание и доступность? | [`ToolPolicy`](moonmcp/registry.py) задаёт политику, [`select_profile`](moonmcp/catalog.py) отбирает имена, [`ToolSpec`](moonmcp/toolspec.py) описывает возможности, [`search`](moonmcp/toolsearch.py) ищет в каталоге. | [Согласованность](tests/test_registry_contract.py), [карточки](tests/test_toolspec.py), [поиск](tests/test_tool_search.py) |
| Кто может менять разрешения? | [`policy_for`](moonmcp/owner_config.py) выбирает TOML или [прежний JSON](moonmcp/owner_scope.py) и применяет [политику администратора](docs/OWNER_SCOPE.md). [`load_settings`](moonmcp/config.py) ограничивает запросы клиента. [`build_context`](moonmcp/context.py) отделяет журнал от источника прав. | [Смена политик и перезапуск](tests/test_owner_scope.py) |
| Где проходят проверки и обрабатываются ошибки? | [`ScopeManager`](moonmcp/scope.py), [`active_tool`](moonmcp/server.py), [`safe_tool`](moonmcp/outcomes.py) и [`outcome`](moonmcp/result_status.py). Управляемый вызов дополнительно проходит [`execute_tool`](moonmcp/execution.py). | [Ограничения](tests/test_active_tool_guard.py), [контракт результата](tests/test_outcome_contract.py), [выполнение](tests/test_execution.py) |
| Где хранится состояние проекта? | [`build_context`](moonmcp/context.py) связывает [`ProgramStore`](moonmcp/programs.py), [`RunStore`](moonmcp/runs.py), память и записи. Путь проверяет [`check_journal_root`](moonmcp/persistence.py). | [Программы](tests/test_programs.py), [восстановление](tests/test_run_recovery.py), [ограничения хранилищ](tests/test_persistence_limits.py) |
| Почему флаг есть, а решения по нему нет? | Входные функции в [agent_tools.py](moonmcp/agent_tools.py). [`FlagStore`](moonmcp/flags.py) ведёт флаги, связи и гипотезы. [`FindingsStore`](moonmcp/findings.py) отдельно ведёт записи и решения. | [Флаги](tests/test_flags.py), [проверка флагов](tests/test_flags_review.py), [история записей](tests/test_findings.py) |
| Как запись попадает в память другого клиента? | [`sync_finding`](moonmcp/report/mirror.py) и [`recover_mirrors`](moonmcp/report/mirror.py) связывают запись с [`MemoryStore`](moonmcp/memory.py). Снимки для передачи между клиентами создаёт [`snapshot`](moonmcp/journal_handoff.py). | [Целостность памяти](tests/test_memory_integrity.py), [передача журнала](tests/test_journal_handoff.py) |
| Где знания, заметки и графы? | [Встроенные каталоги](moonmcp/knowledge/), [`search_knowledge_base`](moonmcp/pipeline.py), [`read`](moonmcp/note_sources.py), [`note_card`](moonmcp/note_card.py). Экспорт Obsidian в [`build_vault`](moonmcp/obsidian.py), отдельный снимок Graphify в [`snapshot`](moonmcp/note_graph.py). | [Каталоги](tests/test_knowledge_validation.py), [заметки](tests/test_note_sources.py), [Obsidian](tests/test_obsidian.py), [граф](tests/test_note_graph.py) |
| Где разделены оценка, рецензия и ответ площадки? | [`assess`](moonmcp/report/review.py), [`decide`](moonmcp/report/editorial.py) и [`record_platform`](moonmcp/report/editorial.py). Для чтения сохранённой записи есть [`review_record`](moonmcp/report/desk.py). | [Рецензирование](tests/test_report_review.py), [источники](tests/test_report_references.py) |
| Как формируются рекомендации? | [RemediationGenerator](moonmcp/report/autofix.py) использует [шаблоны и соответствия](moonmcp/report/remediation_catalog.py), [локальные выдержки](moonmcp/report/cheatsheets.py) и [предлагаемые изменения](moonmcp/report/patch_suggestions.py). | [Выбор каталога и шаблона](tests/test_remediation.py), [независимость журналов](tests/test_family_registration.py) |
| Откуда берутся отчёт и публичная сводка? | [reporting.py](moonmcp/reporting.py) сохраняет прежний интерфейс. Форматы вынесены в [Markdown](moonmcp/report/markdown.py) и [SARIF](moonmcp/report/sarif.py). За запись отвечает [atomic_write_text](moonmcp/persistence.py). [`inspect`](moonmcp/insights.py) читает журнал, [`aggregate`](moonmcp/report/counters.py) вычисляет сводку. За копии для передачи отвечает [report/privacy.py](moonmcp/report/privacy.py). | [Экспорт](tests/test_reporting.py), [конфиденциальность](tests/test_report_privacy.py) |
| Где посмотреть активность по инструментам? | [`record`](moonmcp/usage.py) и [`totals`](moonmcp/usage.py) работают с суточными счётчиками. [Семейство monitoring](moonmcp/families/monitoring.py) читает [`AuditLog`](moonmcp/audit.py) и [`TelemetryCollector`](moonmcp/telemetry/collector.py) через `audit_log`, `audit://recent` и `telemetry`. | [Аудит](tests/test_audit.py), [локальные сводки](tests/test_report_privacy.py), [статистика сессии](tests/test_telemetry.py), [изоляция контекстов](tests/test_family_registration.py) |

## Кто управляет заметками и сводками

| Ситуация | Проверить в коде | Подтверждение |
|---|---|---|
| Задача после паузы или перезапуска | [`plan`](moonmcp/note_jobs.py) фиксирует состав пакета. [`control`](moonmcp/note_jobs.py) меняет статус, [`work`](moonmcp/note_jobs.py) ведёт очередь, [`_step`](moonmcp/note_jobs.py) проверяет ревизию перед записью. | [Очередь и сбои](tests/test_note_jobs.py) |
| На компьютере нельзя обработать Markdown | [`_calculate`](moonmcp/note_jobs.py) вызывает встроенный процесс, [`_confine`](moonmcp/_note_worker.py) устанавливает ограничения Linux до чтения заметки. | [Руководство](docs/NOTE_JOBS_RU.md) |
| Доступ к сводке закончился | [`AgentAccess`](moonmcp/journal_access.py) и [`console`](moonmcp/journal_access.py) живут у издателя. Запрос обслуживают [`server`](moonmcp/report_transport.py) и [`tool_result`](moonmcp/journal_checks.py). | [Срок и отзыв доступа](tests/test_journal_access.py) |
| Один из источников перестал отвечать | [`Federation`](moonmcp/reader_federation.py) отвечает за разделы. [`federate`](moonmcp/report_transport.py) читает целые снимки. [`JournalSources`](moonmcp/families/journal_peers.py) относится к опциональным инструментам главного сервера. | [Разделы](tests/test_reader_federation.py), [источники](tests/test_journal_peers.py), [проверка установленного пакета](scripts/note_federation_check.py) |

Локальное [дерево состояний](moonmcp/agent_state.py) и [сводные счётчики](moonmcp/report/counters.py) можно импортировать без открытия журнала. [Тесты независимости](tests/test_local_boundaries.py) запускают импорты в отдельных процессах.

## Остальные части пакета

- [net](moonmcp/net/), [web](moonmcp/web/), [recon](moonmcp/recon/) и [intel](moonmcp/intel/) содержат транспорт и предметные библиотеки. Наличие модуля в пакете само по себе не означает, что он опубликован как команда MCP.
- [external](moonmcp/external/) содержит адаптеры известных программ. Тип [`ToolSpec`](moonmcp/external/cli.py) здесь относится к описанию CLI. У одноимённого типа в [toolspec.py](moonmcp/toolspec.py) другая роль.
- [orchestration](moonmcp/orchestration/) поставляется как Python-библиотека. Её поведение проверяет [набор под pytest](tests/test_orchestration.py). Собственной команды и регистрации в основном MCP-сервере у пакета нет.
- [interface](moonmcp/interface/) содержит [`ViewerServer`](moonmcp/interface/viewer.py). У локального HTML-экспорта журнала свой [`viewer`](moonmcp/insights.py). Файл [cicd.py](moonmcp/interface/cicd.py) остаётся в wheel для совместимости Python-импортов. Рабочие процессы репозитория берутся из [.github/workflows](.github/workflows).
- [research.py](moonmcp/research.py) и [research_runtime.py](moonmcp/research_runtime.py) относятся к отдельному окружению фиксированных экспериментов. [evaluation.py](moonmcp/evaluation.py) и [bench.py](moonmcp/bench.py) отвечают за измерения. Результаты экспериментов следует читать вместе с условиями их проведения.

## Как обновлять карту

1. При изменении точки входа, владельца данных или границы процесса обновите соответствующую строку здесь и статус в [плане V3](docs/ARCHITECTURE_V3_ROADMAP.md).
2. После добавления или удаления Python-файлов отметьте пути в Git и запустите `python scripts/code_map.py`. Генератор обновляет только [инвентаризацию](docs/CODE_INVENTORY.md).
3. Запустите `python scripts/code_map.py --check`. Проверяются состав индекса, все команды из метаданных пакета, относительные ссылки и определения, подписанные в ссылках одиночным именем Python в обратных кавычках. Правильность описания поведения по-прежнему проверяют тесты и ревью.
4. Для сравнения зависимостей запустите `python -I scripts/import_map.py --base "$(git rev-parse origin/main)"`. [Скрипт](scripts/import_map.py) выводит JSON. В `no_package_imports` проверьте альтернативные ссылки, в `delta` ищите новые циклы. [Примеры проверок](tests/test_import_map.py) используют временный репозиторий.

[Регистрация инструментов](docs/TOOL_ARCHITECTURE.md) · [Формат результата](docs/TOOL_OUTCOMES.md) · [Передача журнала](docs/JOURNAL_HANDOFF.md) · [Конфиденциальность](docs/JOURNAL_PRIVACY.md) · [Проверки CI](.github/workflows/ci.yml)

## Унаследованные материалы

- Обычный CI собирает тесты из [tests/](tests/). Корневой `test_proxy_rules.py` остался как унаследованный ручной сценарий. Автоматический [тест ограничений правил](tests/test_proxy_rule_boundaries.py) проверяет выбор хоста, выключенное и удалённое правило и сохранность исходного запроса.
- `docs/DATABASE_RESEARCH.md`, `docs/NUCLEI_COVERAGE.md` и `docs/RESEARCH_GAPS.md` сохранены как исторические материалы. Сведения о текущем состоянии собраны в [сверке дорожной карты](docs/ROADMAP_STATUS_2026-12-20.md).
- Ранние записи о сопровождении собраны в [архиве журнала изменений](changelog/README.md).
