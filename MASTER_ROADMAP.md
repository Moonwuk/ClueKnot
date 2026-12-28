# ClueKnot · Единая дорожная карта

Здесь собраны задачи по журналу, панели, совместимости и обслуживанию проекта. Для оценки оставшейся работы считаем только карточки из [реестра](docs/master_roadmap.json). Исторические таблицы учитываются отдельно.

**Всего 41 · Завершено 24 · Осталось 17**

Готово | Частично | Нужна проверка | В плане
---: | ---: | ---: | ---:
24 | 8 | 7 | 2

«Готово» относится к указанному критерию. «Частично» означает, что часть работы ещё впереди. «Нужна проверка» требует отдельного опыта или подтверждения владельца. «В плане» обозначает предложение. Для незавершённых карточек ссылки ведут на текущую основу и её тест.

## Порядок работы

Этапы P14–P19 задают порядок работы. В P18 входят также оставшиеся задачи V3. Их считаем один раз в разделе V3. Нумерация Dashboard самостоятельная. В DASH-BASE объединены изменения из PR №78–83.

| Раздел | Осталось | Ближайшая открытая задача |
| --- | ---: | --- |
| [P14 · Единая карта проекта](#section-p14) | 0 из 1 | — |
| [P15 · Память и перенос между клиентами](#section-p15) | 4 из 4 | Восстановление общего журнала Hermes и OpenCode |
| [P16 · Идентичность и масштаб графа](#section-p16) | 2 из 2 | Устойчивые идентификаторы в исторических снимках |
| [P17 · Качество ответов на учебных данных](#section-p17) | 3 из 3 | Контрольное сравнение реальных моделей на заданиях CI |
| [P18 · Совместимость и поддержка кода](#section-p18) | 1 из 1 | Расширение проверок SDK 2.x |
| [P19 · Хранение, измерения и поставка](#section-p19) | 4 из 4 | История производительности Dashboard |
| [V3 · Architecture V3](#section-v3) | 3 из 8 | Единая последовательность регистрации приложения |
| [DASH · Dashboard](#section-dash) | 0 из 12 | — |
| [CORE · Общие функции](#section-core) | 0 из 6 | — |

<a id="section-p14"></a>

## P14 · Единая карта проекта

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p14-01"></a>**[P14-01](docs/ROADMAP.md)** · Единый реестр и автоматическая сверка <br>[Код](scripts/master_roadmap.py) · [Тест](tests/test_master_roadmap.py#L12 "tests/test_master_roadmap.py::test_repository_roadmap_is_current") | Готово | Состояние задачи назначает человек. Проверка не оценивает качество реализации. | Реестр воспроизводится из карточек и исторических таблиц. CI отклоняет расхождения и показывает изменения относительно базы PR. |

<a id="section-p15"></a>

## P15 · Память и перенос между клиентами

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p15-01"></a>**[P15-01](docs/JOURNAL_INTEGRITY.md)** · Восстановление общего журнала Hermes и OpenCode <br>[Код](moonmcp/safeguard.py) · [Тест](tests/test_safeguard.py#L331 "tests/test_safeguard.py::test_restored_bookmark_in_two_fresh_readers") | Нужна проверка | Тест использует два читателя SDK. Установленные клиенты могут читать разные каталоги. | В отдельной копии после перезапуска оба клиента читают одну контрольную запись и её закладку. Сверены идентификаторы и версия, исходный журнал не меняется. |
| <a id="p15-02"></a>**[P15-02](docs/ROADMAP_STATUS_2026-12-20.md)** · Подтверждение источников локальной библиотеки <br>[Код](moonmcp/toolsearch.py) · [Тест](tests/test_journal_search.py#L116 "tests/test_journal_search.py::test_journal_lookup_with_configured_document_sources") | Нужна проверка | Тест сверяет выбор источника по формулировке запроса. Содержимое локальной библиотеки владельца в Git не входит. | В каждом клиенте найдены один учебный шаблон и одна справочная запись. Отдельно проверен недоступный источник. Сохранены только статусы. |
| <a id="p15-03"></a>**[P15-03](docs/OBSIDIAN.md)** · Сверка заметок Obsidian и графа документов <br>[Код](moonmcp/note_graph.py) · [Тест](tests/test_note_graph.py#L56 "tests/test_note_graph.py::test_graphify_when_installed") | Нужна проверка | Тест Graphify зависит от локальной установки. Canvas и встроенный граф не подтверждают её использование. | На отдельной паре учебных заметок зафиксировано совпадение ссылки и версии. Отсутствие Graphify отмечается отдельно от отсутствия связей. |
| <a id="p15-04"></a>**[P15-04](docs/JOURNAL_INTEGRITY.md)** · Возврат к записи после сжатия истории <br>[Код](moonmcp/journal_check.py) · [Тест](tests/test_journal_integrity.py#L236 "tests/test_journal_integrity.py::test_synthetic_compaction_replay_requires_a_distinct_return_in_same_session") | Частично | Искусственное воспроизведение различает копию и повторное чтение. Автономный возврат реального клиента не измерен. | В согласованном наборе обезличенных событий есть раздельные случаи возврата, копии, ошибочного ID и отсутствия данных. Сверены результаты обоих клиентов. |

<a id="section-p16"></a>

## P16 · Идентичность и масштаб графа

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p16-01"></a>**[P16-01](docs/DASHBOARD.md)** · Устойчивые идентификаторы в исторических снимках <br>[Код](moonmcp/dashboard/snapshots.js) · [Тест](tests/test_dashboard_browser.py#L975 "tests/test_dashboard_browser.py::test_evolution_bookmark_identity_survives_rowid_change") | Частично | Тест подтверждает перенос текущего решения и маршрута. Исторический снимок сохраняет локальные номера записей. | После перенумерации закладки и повторного использования её номера история различает обе записи. Неоднозначные старые снимки помечены явно. |
| <a id="p16-02"></a>**[P16-02](docs/DASHBOARD.md)** · Открытие окружения записи за пределами выборки <br>[Код](moonmcp/dashboard/ledger.py) · [Тест](tests/test_dashboard.py#L715 "tests/test_dashboard.py::test_large_journal_bounded_projection_and_keyset") | Частично | Тест подтверждает полный обход указателя. Граф ограничен последними 600 строками каждого источника. | Из указателя открывается запись вне первых 600 строк и её соседи без загрузки всей базы. Указана полнота окружения. |

<a id="section-p17"></a>

## P17 · Качество ответов на учебных данных

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p17-01"></a>**[P17-01](docs/DASHBOARD.md)** · Контрольное сравнение реальных моделей на заданиях CI <br>[Код](moonmcp/dashboard/lab.js) · [Тест](tests/test_dashboard_browser.py#L1129 "tests/test_dashboard_browser.py::test_ci_lab_review_roundtrip_and_report") | Нужна проверка | Тест проверяет расчёт на синтетических ответах. Оценка реальных моделей требует отдельных обезличенных прогонов. | Для двух моделей при одной ревизии ClueKnot и одинаковых 16 заданиях сохранены входы и ответы. Отчёт выделяет пропуски, ложный успех и ложную пустоту. |
| <a id="p17-02"></a>**[P17-02](docs/JOURNAL_RECALL.md)** · RH-01. Самостоятельный выбор источника в учебном журнале <br>[Код](scripts/compare_journal_recall.py) · [Тест](tests/test_journal_recall.py#L6 "tests/test_journal_recall.py::test_saved_bookmarks_and_grading_after_restart") | Нужна проверка | В старом опыте RH-01 вызовы заданы сценарием. Частота обращения сама по себе не измеряет полезность. | При неизменном наборе учебных заметок раздельно измерены выбор верной записи, пропуски, неверные ID и лишние обращения. Отдельная серия меняет только длину каталога чтения. |
| <a id="p17-03"></a>**[P17-03](docs/DASHBOARD.md)** · Сравнение версий ClueKnot на одних заданиях CI <br>[Код](moonmcp/dashboard/lab.js) · [Тест](tests/test_dashboard_browser.py#L1129 "tests/test_dashboard_browser.py::test_ci_lab_review_roundtrip_and_report") | Нужна проверка | Демонстрационные ответы вымышлены. При смене модели и версии одновременно нельзя выделить эффект обновления. | Для одной модели и двух ревизий совпадают входы и условия. В отчёте указаны парные регрессии, неподтверждённые результаты и пропущенные ответы. |

<a id="section-p18"></a>

## P18 · Совместимость и поддержка кода

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p18-01"></a>**[P18-01](README.ru.md)** · Расширение проверок SDK 2.x <br>[Код](.github/workflows/ci.yml) · [Тест](tests/test_sdk_adapter.py#L48 "tests/test_sdk_adapter.py::test_structured_output_validation_survives_protocol_adapter") | Частично | В CI для SDK 2.x запускается выборка тестов на Python 3.11. Полная матрица использует SDK 1.x. | Общие тесты совместимости запускаются на обеих ветках SDK. Остаточные тесты только для 1.x перечислены и обоснованы. |

<a id="section-p19"></a>

## P19 · Хранение, измерения и поставка

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="p19-01"></a>**[P19-01](docs/DASHBOARD.md)** · История производительности Dashboard <br>[Код](scripts/dashboard_benchmark.py) · [Тест](tests/test_dashboard.py#L866 "tests/test_dashboard.py::test_dashboard_benchmark_isolated_json") | В плане | В CI уже выполняется быстрый замер установленного пакета. История JSON по коммитам отдельно не сохраняется. | Для двух последовательных коммитов main доступны отчёты с SHA, версиями среды, размером набора, p50 и p95. Сравнение учитывает одинаковые условия. |
| <a id="p19-02"></a>**[P19-02](docs/SECURITY_ROADMAP.md)** · Сроки хранения оригиналов, зеркал и архивов <br>[Код](moonmcp/report_retention.py) · [Тест](tests/test_journal_safety.py#L205 "tests/test_journal_safety.py::test_prune_dry_run_change_then_confirm") | Частично | Действующая очистка охватывает производные отчёты и дневные счётчики. Копии владельца и исходные данные требуют отдельных решений. | Владелец определил для каждого вида данных срок, доступ и исключения. Предварительный отчёт проверен на копии без удаления оригиналов. |
| <a id="p19-03"></a>**[P19-03](docs/SECURITY_ROADMAP.md)** · Независимая сверка периодов аудита <br>[Код](moonmcp/safeguard.py) · [Тест](tests/test_safeguard.py#L286 "tests/test_safeguard.py::test_frozen_audit_includes_rotated_files") | Частично | Контрольная сумма охватывает файлы остановленного журнала. Полнота последовательности периодов отдельно не проверяется. | Сверка с отдельной ведомостью обнаруживает отсутствие целого периода, а также изменение файла внутри него. |
| <a id="p19-04"></a>**[P19-04](docs/SECURITY_ROADMAP.md)** · Происхождение следующего выпуска <br>[Код](.github/workflows/release.yml) · [Тест](tests/test_build_identity.py#L38 "tests/test_build_identity.py::test_file_fingerprint_changes_with_source") | Нужна проверка | Тест проверяет только отпечаток исходников. Права публикации и аттестации выпуска требуют реальных файлов. | При плановом выпуске проверены полномочия после переименования и обе аттестации для распространяемых файлов. Результат связан с тегом и SHA. |

<a id="section-v3"></a>

## V3 · Architecture V3

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="v3-p0"></a>**[V3-P0](docs/ARCHITECTURE_V3_ROADMAP.md)** · Сверка публичных метаданных MCP <br>[Код](scripts/mcp_contract.py) · [Тест](tests/test_mcp_contract.py#L22 "tests/test_mcp_contract.py::test_two_fresh_stdio_sessions_match") | Готово | Сравниваются описания и схемы. Приведённый тест повторяет только полный профиль. | Снимки пяти профилей в двух режимах сравниваются при одинаковой версии SDK. Смена схемы определяется отдельно от перестановки. |
| <a id="v3-p1a"></a>**[V3-P1a](docs/ARCHITECTURE_V3_ROADMAP.md)** · Жизненный цикл встроенного журнала <br>[Код](moonmcp/journal_state.py) · [Тест](tests/test_journal_lifetime.py#L30 "tests/test_journal_lifetime.py::test_first_access_is_serialized_and_shutdown_releases_all_handles") | Готово | Два приложения с одним каталогом по-прежнему читают общие данные. | При конкурентном первом чтении открывается один набор хранилищ. При выходе все соединения закрываются. |
| <a id="v3-p1b"></a>**[V3-P1b](docs/ARCHITECTURE_V3_ROADMAP.md)** · Единая последовательность регистрации приложения <br>[Код](moonmcp/visibility.py) · [Тест](tests/test_profile_finalization.py#L204 "tests/test_profile_finalization.py::test_both_entry_points_close_registration") | Частично | Закрытие регистрации общее, но объявления в основном сервере и сборка семейств ещё разделены. | Регистрации собираются в одном явном порядке. Обе точки входа отвергают позднее добавление. Сверка P0 подтверждает совместимость. |
| <a id="v3-p2a"></a>**[V3-P2a](docs/ARCHITECTURE_V3_ROADMAP.md)** · Совместимость форматов Markdown и SARIF <br>[Код](moonmcp/report/sarif.py) · [Тест](tests/test_reporting.py#L32 "tests/test_reporting.py::test_report_imports_and_metadata_remain_compatible") | Готово | Перенос форматирования охватывает часть семи крупных файлов V3. | Реализации форматов отделены от точки входа. Прежние импорты указывают на те же функции, метаданные документов сохраняются. |
| <a id="v3-p2b"></a>**[V3-P2b](docs/ARCHITECTURE_V3_ROADMAP.md)** · Четыре встроенные таблицы как ресурсы пакета <br>[Код](moonmcp/knowledge/validation.py) · [Тест](tests/test_knowledge_validation.py#L27 "tests/test_knowledge_validation.py::test_installed_catalogs_validate_without_network") | В плане | Валидатор уже проверяет текущие коллекции. Четыре больших модуля всё ещё хранят таблицы в Python. | После установки wheel старые импорты и версии схем сохранены. Поля, типы и порядок всех коллекций совпадают с исходными. |
| <a id="v3-p3a"></a>**[V3-P3a](docs/ARCHITECTURE_V3_ROADMAP.md)** · Снятие оставшихся исключений mypy <br>[Код](pyproject.toml) · [Тест](tests/test_dashboard_contract.py#L43 "tests/test_dashboard_contract.py::test_type_checks_have_no_whole_module_exemptions") | Частично | Отключены отдельные категории диагностики в шести модулях. Полных исключений модулей больше нет. | В шести модулях сняты выборочные отключения. Штатный mypy проходит без полных исключений модулей. |
| <a id="v3-p3b"></a>**[V3-P3b](docs/ARCHITECTURE_V3_ROADMAP.md)** · Запрет новых циклических зависимостей <br>[Код](scripts/import_map.py) · [Тест](tests/test_import_map.py#L43 "tests/test_import_map.py::test_new_cycles_fail_including_when_a_nested_import_becomes_eager") | Готово | Осталась документированная группа с отложенными импортами. Статический анализ не измеряет все пути выполнения. | CI сравнивает импорты с базовым коммитом и отклоняет новые рёбра в циклах. |
| <a id="v3-p4"></a>**[V3-P4](docs/ARCHITECTURE_V3_ROADMAP.md)** · Актуальная карта кода и проверка кандидатов на удаление <br>[Код](scripts/code_map.py) · [Тест](tests/test_code_map.py#L8 "tests/test_code_map.py::test_code_map_matches_checkout") | Готово | Отсутствие входящих импортов само по себе не подтверждает, что модуль никому не нужен. | Карта совпадает с файлами Git. В CI для PR сохраняется отчёт сравнения импортов с базовым коммитом. |

<a id="section-dash"></a>

## DASH · Dashboard

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="dash-base"></a>**[DASH-BASE](docs/DASHBOARD.md)** · Локальный журнал, граф и карта OSI <br>[Код](moonmcp/dashboard/ui.js) · [Тест](tests/test_dashboard_browser.py#L367 "tests/test_dashboard_browser.py::test_graph_workspace") | Готово | PR №78–83 не закрепляют нумерацию P0–P2. Карта использует только сведения журнала и настройки владельца. | Переход между графом, картой OSI и историей сохраняет выбранную запись и фильтры. |
| <a id="dash-03"></a>**[DASH-03](docs/DASHBOARD.md)** · Поиск изолированных записей и возможных дубликатов <br>[Код](moonmcp/dashboard/graph_review.py) · [Тест](tests/test_dashboard_browser.py#L522 "tests/test_dashboard_browser.py::test_graph_review_navigation_and_privacy") | Готово | Совпадение требует проверки владельца. За пределами выборки могут быть другие связи. | Читатель видит изолированную запись, владелец видит также пару возможных дубликатов и может открыть обе карточки. |
| <a id="dash-04"></a>**[DASH-04](docs/DASHBOARD.md)** · Связность, пропуски и история решений <br>[Код](moonmcp/dashboard/workspace.js) · [Тест](tests/test_dashboard_browser.py#L619 "tests/test_dashboard_browser.py::test_integrity_groups_and_decisions") | Готово | Группы связности вычисляются без учёта направления в пределах загруженного графа. | Разорванная связь уменьшает показатель полноты, а отмена решения оставляет запись в истории. |
| <a id="dash-05"></a>**[DASH-05](docs/DASHBOARD.md)** · Холст, маршруты и воспроизведение снимков <br>[Код](moonmcp/dashboard/board.js) · [Тест](tests/test_dashboard_browser.py#L648 "tests/test_dashboard_browser.py::test_local_board_layout_path_and_snapshot") | Готово | Путь вычисляется по загруженным связям в обе стороны. На одной странице видно до 20 узлов. | Пользователь находит маршрут, закрепляет карточку, восстанавливает её положение и открывает снимок. |
| <a id="dash-06"></a>**[DASH-06](docs/DASHBOARD.md)** · Пометки памяти и сверка ведомостей клиентов <br>[Код](moonmcp/dashboard/notebook.js) · [Тест](tests/test_dashboard_browser.py#L692 "tests/test_dashboard_browser.py::test_notebook_reversible_decisions_and_reconciliation") | Готово | Ведомости импортируются вручную. Панель не синхронизирует базы клиентов. | Панель показывает расхождение в ведомости. Отмена объединения возвращает обе карточки без изменения исходного журнала. |
| <a id="dash-07"></a>**[DASH-07](docs/DASHBOARD.md)** · Учёт копий, ошибок и повторных попыток <br>[Код](moonmcp/dashboard/activity.js) · [Тест](tests/test_dashboard_browser.py#L733 "tests/test_dashboard_browser.py::test_operations_distinguish_retries_and_copies") | Готово | Сводка зависит от идентификаторов сессии и вызова в обезличенном файле. | В примере CI восемь уникальных вызовов, одна копия и одна повторная попытка учитываются раздельно. |
| <a id="dash-08"></a>**[DASH-08](docs/DASHBOARD.md)** · Диагностика и постраничное чтение хранилища <br>[Код](moonmcp/dashboard/health.py) · [Тест](tests/test_dashboard.py#L715 "tests/test_dashboard.py::test_large_journal_bounded_projection_and_keyset") | Готово | Указатель читает до 200 строк за запрос. Полный обход указателя не расширяет текущую выборку графа. | На 100 000 объектах указатель возвращает все номера по порядку, а граф отмечает неполноту выборки. |
| <a id="dash-09"></a>**[DASH-09](docs/DASHBOARD.md)** · Общая рабочая копия владельца и счётчики использования <br>[Код](moonmcp/journal_views.py) · [Тест](tests/test_dashboard_browser.py#L836 "tests/test_dashboard_browser.py::test_owner_workspace_disk_roundtrip_and_conflict") | Готово | Требуется явное сохранение. Импортированные журналы операций и ответы лаборатории в рабочую копию не входят. | После повторного входа восстановлены вид, снимок и решения. Запись из устаревшей вкладки отклонена. |
| <a id="dash-10"></a>**[DASH-10](docs/DASHBOARD.md)** · История связей и подтверждённые периоды действия <br>[Код](moonmcp/dashboard/evolution.js) · [Тест](tests/test_dashboard_browser.py#L931 "tests/test_dashboard_browser.py::test_evolution_snapshot_gaps_and_neighbours") | Готово | Наблюдения относятся к сохранённым срезам. События между ними неизвестны. | Исчезновение связи фиксируется при полном чтении. При неполном чтении виден статус нехватки данных. |
| <a id="dash-11"></a>**[DASH-11](docs/DASHBOARD.md)** · Хронология и дерево операций <br>[Код](moonmcp/dashboard/activity.js) · [Тест](tests/test_dashboard_browser.py#L1031 "tests/test_dashboard_browser.py::test_operations_merge_timeline_and_trace_siblings") | Готово | Для дерева нужны явные идентификаторы этапов. Поддерживается локальный JSON или JSONL, полный импорт OTLP отсутствует. | Пользователь различает журнал и импорт, переходит к родителю, а пересекающиеся интервалы учитываются однократно. |
| <a id="dash-12"></a>**[DASH-12](docs/DASHBOARD.md)** · Лаборатория сравнения ответов на задания CI <br>[Код](moonmcp/dashboard/lab.js) · [Тест](tests/test_dashboard_browser.py#L1129 "tests/test_dashboard_browser.py::test_ci_lab_review_roundtrip_and_report") | Готово | Ответы импортируются владельцем. Встроенный пример синтетический, внешние модели панель не запускает. | На 16 заданиях воспроизводятся одна регрессия, два улучшения и один пропуск. Оценка владельца сохраняется при повторном импорте. |
| <a id="dash-13"></a>**[DASH-13](docs/DASHBOARD.md)** · Контроль документации и производительности панели <br>[Код](scripts/dashboard_benchmark.py) · [Тест](tests/test_dashboard.py#L866 "tests/test_dashboard.py::test_dashboard_benchmark_isolated_json") | Готово | Замер охватывает подготовку данных в Python без отрисовки. Декомпозиция сервера и снятие исключений типизации продолжаются в V3. | В CI проверяются разделы и лимиты руководства. Быстрый замер читает 10 000 объектов и выдаёт p50 и p95. |

<a id="section-core"></a>

## CORE · Общие функции

| Задача и источник | Статус | Границы проверки | Критерий готовности |
| --- | --- | --- | --- |
| <a id="core-01"></a>**[CORE-01](README.ru.md)** · Настройки владельца в clueknot.toml <br>[Код](moonmcp/owner_config.py) · [Тест](tests/test_owner_config.py#L129 "tests/test_owner_config.py::test_conflicting_clients_cannot_replace_owner_preferences") | Готово | Прежние установки без файла используют собственные настройки. | Установленные настройки имеют приоритет. Конфликтующий ввод клиента отклонён, исходный файл сохранён. |
| <a id="core-02"></a>**[CORE-02](docs/VERSIONING.md)** · Идентификация установленной сборки <br>[Код](moonmcp/build_identity.py) · [Тест](tests/test_build_identity.py#L11 "tests/test_build_identity.py::test_doctor_tracks_two_identical_version_checkouts") | Готово | Совпадение версии пакета ещё не гарантирует совпадения исходников работающих процессов. | Для двух рабочих копий с одной версией диагностика различает сборки и сохраняет историю. |
| <a id="core-03"></a>**[CORE-03](docs/LOCAL_CHECK_STATUS.md)** · Раздельные статусы полноты и результата CI <br>[Код](moonmcp/ci_status.py) · [Тест](tests/test_local_status.py#L57 "tests/test_local_status.py::test_frozen_ci_examples") | Готово | Этот тест проверяет правила на фиксированном наборе. Оценка ответов моделей вынесена в P17. | Во всех 16 случаях совпадают оба поля. Частичные данные не выдают за успешное прохождение всех проверок. |
| <a id="core-04"></a>**[CORE-04](docs/ARCHITECTURE_V2.md)** · Отзыв доступа к локальным сводкам <br>[Код](moonmcp/reader_federation.py) · [Тест](tests/test_reader_federation.py#L49 "tests/test_reader_federation.py::test_independent_owners_and_no_cached_success") | Готово | Доступ распространяется только на фиксированные разделы локальных сводок. Общая изоляция произвольных процессов этим не обеспечивается. | После отзыва клиент не получает прежнюю сводку из кеша. Независимый издатель сохраняет доступность. |
| <a id="core-05"></a>**[CORE-05](docs/SECURITY_ROADMAP.md)** · Холодное копирование журнала <br>[Код](moonmcp/safeguard.py) · [Тест](tests/test_safeguard.py#L225 "tests/test_safeguard.py::test_round_trip_after_stop_and_no_overwrite") | Готово | Остановка всех процессов обязательна. Согласованный снимок работающих баз не заявлен. | На POSIX копия проходит сверку и восстанавливается в новый каталог. Существующий каталог назначения не перезаписывается. |
| <a id="core-06"></a>**[CORE-06](docs/SECURITY_ROADMAP.md)** · Защита редакций заметок при чтении <br>[Код](moonmcp/note_sources.py) · [Тест](tests/test_safeguard.py#L191 "tests/test_safeguard.py::test_note_policy_applies_to_the_bytes_read") | Готово | Проверка выбранных версий не отзывает уже выданные копии или индексы. | После изменения байтов одобренной заметки чтение по прежней контрольной сумме отклонено. |

## Исторические таблицы

В [архиве](roadmaps/README.md) 15 слоёв, 311 строк и **300 уникальных пар «слой + ID»**. В обзоре от 15 декабря упомянуто 60 пар. Метка [15.12](docs/ROADMAP_STATUS_2026-12-15.md) ведёт к соответствующей строке. С карточками сопоставлено 11 пар. Стрелка ведёт к связанной карточке. Статус карточки не переносится на старое требование. Для остальных ID здесь сохранены исходные строки без новой оценки. Повторы отмечены дополнительными ссылками.

[Сверка 15 декабря](docs/ROADMAP_STATUS_2026-12-15.md) · [Сверка 20 декабря](docs/ROADMAP_STATUS_2026-12-20.md) · [Ранние планы](docs/ROADMAP.md)

**Слой 01 · 22**

[S1](roadmaps/01-safety-core.md#L297) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L69) · [P1](roadmaps/01-safety-core.md#L298) · [S2](roadmaps/01-safety-core.md#L299) · [C1](roadmaps/01-safety-core.md#L300) · [X2](roadmaps/01-safety-core.md#L301) · [A1](roadmaps/01-safety-core.md#L302) · [A2](roadmaps/01-safety-core.md#L303) · [S3](roadmaps/01-safety-core.md#L304) · [S4](roadmaps/01-safety-core.md#L305) · [S5](roadmaps/01-safety-core.md#L306) · [S6](roadmaps/01-safety-core.md#L307) · [S7](roadmaps/01-safety-core.md#L308) · [S8](roadmaps/01-safety-core.md#L309) · [C2](roadmaps/01-safety-core.md#L310) · [C3](roadmaps/01-safety-core.md#L311) · [C4](roadmaps/01-safety-core.md#L312) · [X1](roadmaps/01-safety-core.md#L313) · [X3](roadmaps/01-safety-core.md#L314) · [P2](roadmaps/01-safety-core.md#L315) · [P3](roadmaps/01-safety-core.md#L316) · [P4](roadmaps/01-safety-core.md#L317) · [A3](roadmaps/01-safety-core.md#L318)

**Слой 02 · 22**

[T1](roadmaps/02-transport.md#L256) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L69) · [T2](roadmaps/02-transport.md#L257) · [T3](roadmaps/02-transport.md#L258) · [R1](roadmaps/02-transport.md#L259) · [L1](roadmaps/02-transport.md#L260) · [D1](roadmaps/02-transport.md#L261) · [D2](roadmaps/02-transport.md#L262) · [D3](roadmaps/02-transport.md#L263) · [L2](roadmaps/02-transport.md#L264) · [L3](roadmaps/02-transport.md#L265) · [L4](roadmaps/02-transport.md#L266) · [J1](roadmaps/02-transport.md#L267) · [J2](roadmaps/02-transport.md#L268) · [J3](roadmaps/02-transport.md#L269) · [P1](roadmaps/02-transport.md#L270) · [P2](roadmaps/02-transport.md#L271) · [P3](roadmaps/02-transport.md#L272) · [R2](roadmaps/02-transport.md#L273) · [R3](roadmaps/02-transport.md#L274) · [T4](roadmaps/02-transport.md#L275) · [T5](roadmaps/02-transport.md#L276) · [T6](roadmaps/02-transport.md#L277)

**Слой 03 · 53**

[RC8](roadmaps/03-recon.md#L96) · [RC35](roadmaps/03-recon.md#L97) · [CR1](roadmaps/03-recon.md#L98) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L70) · [RC16](roadmaps/03-recon.md#L99) · [RC28](roadmaps/03-recon.md#L100) · [RC32](roadmaps/03-recon.md#L101) · [RC38](roadmaps/03-recon.md#L102) · [RC41](roadmaps/03-recon.md#L103) · [RC43](roadmaps/03-recon.md#L104) · [RC48](roadmaps/03-recon.md#L105) · [RC3](roadmaps/03-recon.md#L106) · [RC4](roadmaps/03-recon.md#L107) · [RC11](roadmaps/03-recon.md#L108) · [RC12](roadmaps/03-recon.md#L109) · [RC21](roadmaps/03-recon.md#L110) · [RC9](roadmaps/03-recon.md#L111) · [CA1](roadmaps/03-recon.md#L112) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L70) · [CA2](roadmaps/03-recon.md#L113) · [CR2](roadmaps/03-recon.md#L114) · [CR3](roadmaps/03-recon.md#L115) · [RC1](roadmaps/03-recon.md#L116) · [RC2](roadmaps/03-recon.md#L117) · [RC5](roadmaps/03-recon.md#L118) · [RC6](roadmaps/03-recon.md#L119) · [RC7](roadmaps/03-recon.md#L120) · [RC10](roadmaps/03-recon.md#L121) · [RC13](roadmaps/03-recon.md#L122) · [RC14](roadmaps/03-recon.md#L123) · [RC15](roadmaps/03-recon.md#L124) · [RC17](roadmaps/03-recon.md#L125) · [RC18](roadmaps/03-recon.md#L126) · [RC19](roadmaps/03-recon.md#L127) · [RC20](roadmaps/03-recon.md#L128) · [RC23](roadmaps/03-recon.md#L129) · [RC24](roadmaps/03-recon.md#L130) · [RC25](roadmaps/03-recon.md#L131) · [RC26](roadmaps/03-recon.md#L132) · [RC27](roadmaps/03-recon.md#L133) · [RC29](roadmaps/03-recon.md#L134) · [RC30](roadmaps/03-recon.md#L135) · [RC31](roadmaps/03-recon.md#L136) · [RC33](roadmaps/03-recon.md#L137) · [RC34](roadmaps/03-recon.md#L138) · [RC36](roadmaps/03-recon.md#L139) · [RC37](roadmaps/03-recon.md#L140) · [RC39](roadmaps/03-recon.md#L141) · [RC40](roadmaps/03-recon.md#L142) · [RC42](roadmaps/03-recon.md#L143) · [RC44](roadmaps/03-recon.md#L144) · [RC45](roadmaps/03-recon.md#L145) · [RC46](roadmaps/03-recon.md#L146) · [RC47](roadmaps/03-recon.md#L147) · [RC49](roadmaps/03-recon.md#L148)

**Слой 04 · 24**

[WI1](roadmaps/04-web-injection.md#L29) [+2](roadmaps/04-web-injection.md#L142) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L71) · [WI2](roadmaps/04-web-injection.md#L30) [+2](roadmaps/04-web-injection.md#L143) · [WI3](roadmaps/04-web-injection.md#L31) [+2](roadmaps/04-web-injection.md#L144) · [WI4](roadmaps/04-web-injection.md#L32) [+2](roadmaps/04-web-injection.md#L145) · [WI5](roadmaps/04-web-injection.md#L146) · [WI6](roadmaps/04-web-injection.md#L147) · [WI7](roadmaps/04-web-injection.md#L148) · [WI8](roadmaps/04-web-injection.md#L149) · [WI9](roadmaps/04-web-injection.md#L150) · [WI10](roadmaps/04-web-injection.md#L151) · [WI11](roadmaps/04-web-injection.md#L152) · [WI12](roadmaps/04-web-injection.md#L153) · [WI13](roadmaps/04-web-injection.md#L154) · [WI14](roadmaps/04-web-injection.md#L155) · [WI15](roadmaps/04-web-injection.md#L156) · [WI16](roadmaps/04-web-injection.md#L157) · [WI17](roadmaps/04-web-injection.md#L158) · [WI18](roadmaps/04-web-injection.md#L159) · [WI19](roadmaps/04-web-injection.md#L160) · [WI20](roadmaps/04-web-injection.md#L161) · [WI21](roadmaps/04-web-injection.md#L162) · [WI22](roadmaps/04-web-injection.md#L163) · [WI23](roadmaps/04-web-injection.md#L164) · [WI24](roadmaps/04-web-injection.md#L165)

**Слой 05 · 19**

[WA4](roadmaps/05-web-auth.md#L119) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L72) · [WA5](roadmaps/05-web-auth.md#L120) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L72) · [WA6](roadmaps/05-web-auth.md#L121) · [WA8](roadmaps/05-web-auth.md#L122) · [WA12](roadmaps/05-web-auth.md#L123) · [WA13](roadmaps/05-web-auth.md#L124) · [WA16](roadmaps/05-web-auth.md#L125) · [WA17](roadmaps/05-web-auth.md#L126) · [WA1](roadmaps/05-web-auth.md#L127) · [WA2](roadmaps/05-web-auth.md#L128) · [WA3](roadmaps/05-web-auth.md#L129) · [WA7](roadmaps/05-web-auth.md#L130) · [WA9](roadmaps/05-web-auth.md#L131) · [WA10](roadmaps/05-web-auth.md#L132) · [WA11](roadmaps/05-web-auth.md#L133) · [WA14](roadmaps/05-web-auth.md#L134) · [WA15](roadmaps/05-web-auth.md#L135) · [WA18](roadmaps/05-web-auth.md#L136) · [WA19](roadmaps/05-web-auth.md#L137)

**Слой 06 · 12**

[WP1](roadmaps/06-web-protocol.md#L119) · [WP2](roadmaps/06-web-protocol.md#L120) · [WP3](roadmaps/06-web-protocol.md#L121) · [WP4](roadmaps/06-web-protocol.md#L122) · [WP5](roadmaps/06-web-protocol.md#L123) · [WP6](roadmaps/06-web-protocol.md#L124) · [WP7](roadmaps/06-web-protocol.md#L125) · [WP8](roadmaps/06-web-protocol.md#L126) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L73) · [WP9](roadmaps/06-web-protocol.md#L127) · [WP10](roadmaps/06-web-protocol.md#L128) · [WP11](roadmaps/06-web-protocol.md#L129) · [WP12](roadmaps/06-web-protocol.md#L130)

**Слой 07 · 22**

[WL1](roadmaps/07-web-logic-modern.md#L30) [+2](roadmaps/07-web-logic-modern.md#L168) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L71) · [WL2](roadmaps/07-web-logic-modern.md#L31) [+2](roadmaps/07-web-logic-modern.md#L169) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L71) · [WL3](roadmaps/07-web-logic-modern.md#L32) [+2](roadmaps/07-web-logic-modern.md#L170) · [WL5](roadmaps/07-web-logic-modern.md#L33) [+2](roadmaps/07-web-logic-modern.md#L171) · [WL7](roadmaps/07-web-logic-modern.md#L34) [+2](roadmaps/07-web-logic-modern.md#L172) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L71) · [WL8](roadmaps/07-web-logic-modern.md#L35) [+2](roadmaps/07-web-logic-modern.md#L173) · [WL9](roadmaps/07-web-logic-modern.md#L36) [+2](roadmaps/07-web-logic-modern.md#L174) · [WL15](roadmaps/07-web-logic-modern.md#L175) · [WL16](roadmaps/07-web-logic-modern.md#L176) · [WL17](roadmaps/07-web-logic-modern.md#L177) · [WL6](roadmaps/07-web-logic-modern.md#L178) · [WL4](roadmaps/07-web-logic-modern.md#L179) · [WL10](roadmaps/07-web-logic-modern.md#L180) · [WL11](roadmaps/07-web-logic-modern.md#L181) · [WL12](roadmaps/07-web-logic-modern.md#L182) · [WL13](roadmaps/07-web-logic-modern.md#L183) · [WL14](roadmaps/07-web-logic-modern.md#L184) · [WL18](roadmaps/07-web-logic-modern.md#L185) · [WL19](roadmaps/07-web-logic-modern.md#L186) · [WL20](roadmaps/07-web-logic-modern.md#L187) · [WL21](roadmaps/07-web-logic-modern.md#L188) · [WL22](roadmaps/07-web-logic-modern.md#L189)

**Слой 08 · 31**

[WE4](roadmaps/08-web-bypass-exposure.md#L180) · [WE17](roadmaps/08-web-bypass-exposure.md#L181) · [WE18](roadmaps/08-web-bypass-exposure.md#L182) · [WE19](roadmaps/08-web-bypass-exposure.md#L183) · [WE25](roadmaps/08-web-bypass-exposure.md#L184) · [WE26](roadmaps/08-web-bypass-exposure.md#L185) · [WE1](roadmaps/08-web-bypass-exposure.md#L186) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L74) · [WE20](roadmaps/08-web-bypass-exposure.md#L187) · [WE21](roadmaps/08-web-bypass-exposure.md#L188) · [WE22](roadmaps/08-web-bypass-exposure.md#L189) · [WE14](roadmaps/08-web-bypass-exposure.md#L190) · [WE7](roadmaps/08-web-bypass-exposure.md#L191) · [WE29](roadmaps/08-web-bypass-exposure.md#L192) · [WE5](roadmaps/08-web-bypass-exposure.md#L193) · [WE9](roadmaps/08-web-bypass-exposure.md#L194) · [WE2](roadmaps/08-web-bypass-exposure.md#L195) · [WE3](roadmaps/08-web-bypass-exposure.md#L196) · [WE6](roadmaps/08-web-bypass-exposure.md#L197) · [WE8](roadmaps/08-web-bypass-exposure.md#L198) · [WE10](roadmaps/08-web-bypass-exposure.md#L199) · [WE11](roadmaps/08-web-bypass-exposure.md#L200) · [WE12](roadmaps/08-web-bypass-exposure.md#L201) · [WE13](roadmaps/08-web-bypass-exposure.md#L202) · [WE15](roadmaps/08-web-bypass-exposure.md#L203) · [WE16](roadmaps/08-web-bypass-exposure.md#L204) · [WE23](roadmaps/08-web-bypass-exposure.md#L205) · [WE24](roadmaps/08-web-bypass-exposure.md#L206) · [WE27](roadmaps/08-web-bypass-exposure.md#L207) · [WE28](roadmaps/08-web-bypass-exposure.md#L208) · [WE30](roadmaps/08-web-bypass-exposure.md#L209) · [WE31](roadmaps/08-web-bypass-exposure.md#L210)

**Слой 09 · 7**

[BR1](roadmaps/09-web-browser.md#L116) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L75) · [BR2](roadmaps/09-web-browser.md#L117) · [BR3](roadmaps/09-web-browser.md#L118) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L75) · [BR4](roadmaps/09-web-browser.md#L119) · [BR5](roadmaps/09-web-browser.md#L120) · [SC1](roadmaps/09-web-browser.md#L121) · [SC2](roadmaps/09-web-browser.md#L122)

**Слой 10 · 21**

[IN1](roadmaps/10-intel.md#L146) · [IN2](roadmaps/10-intel.md#L147) · [IN3](roadmaps/10-intel.md#L148) · [IN4](roadmaps/10-intel.md#L149) · [IN5](roadmaps/10-intel.md#L150) · [IN6](roadmaps/10-intel.md#L151) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L76) · [IN7](roadmaps/10-intel.md#L152) · [IN8](roadmaps/10-intel.md#L153) · [IN9](roadmaps/10-intel.md#L154) · [IN10](roadmaps/10-intel.md#L155) · [IN11](roadmaps/10-intel.md#L156) · [IN12](roadmaps/10-intel.md#L157) · [IN13](roadmaps/10-intel.md#L158) · [IN14](roadmaps/10-intel.md#L159) · [IN15](roadmaps/10-intel.md#L160) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L76) · [IN21](roadmaps/10-intel.md#L161) · [IN16](roadmaps/10-intel.md#L162) · [IN17](roadmaps/10-intel.md#L163) · [IN18](roadmaps/10-intel.md#L164) · [IN19](roadmaps/10-intel.md#L165) · [IN20](roadmaps/10-intel.md#L166)

**Слой 11 · 18**

[KB8](roadmaps/11-knowledge.md#L77) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB9](roadmaps/11-knowledge.md#L78) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB1](roadmaps/11-knowledge.md#L79) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB5](roadmaps/11-knowledge.md#L80) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB11](roadmaps/11-knowledge.md#L81) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB15](roadmaps/11-knowledge.md#L82) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB2](roadmaps/11-knowledge.md#L83) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L46) → [V3-P2b](#v3-p2b) · [KB3](roadmaps/11-knowledge.md#L84) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L47) → [P15-02](#p15-02) · [KB6](roadmaps/11-knowledge.md#L85) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L46) → [V3-P2b](#v3-p2b) · [KB10](roadmaps/11-knowledge.md#L86) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L46) → [V3-P2b](#v3-p2b) · [KB12](roadmaps/11-knowledge.md#L87) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L46) → [V3-P2b](#v3-p2b) · [KB13](roadmaps/11-knowledge.md#L88) · [KB16](roadmaps/11-knowledge.md#L89) · [KB0](roadmaps/11-knowledge.md#L90) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L45) · [KB4](roadmaps/11-knowledge.md#L91) · [KB7](roadmaps/11-knowledge.md#L92) · [KB14](roadmaps/11-knowledge.md#L93) · [KB17](roadmaps/11-knowledge.md#L94)

**Слой 12 · 22**

[MS1](roadmaps/12-memory-state.md#L123) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L49) · [MS2](roadmaps/12-memory-state.md#L124) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L49) · [MS9](roadmaps/12-memory-state.md#L125) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L50) → [P19-03](#p19-03) · [MS3](roadmaps/12-memory-state.md#L126) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L48) · [MS4](roadmaps/12-memory-state.md#L127) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L48) · [MS5](roadmaps/12-memory-state.md#L128) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L49) · [MS10](roadmaps/12-memory-state.md#L129) · [MS12](roadmaps/12-memory-state.md#L130) · [MS14](roadmaps/12-memory-state.md#L131) · [MS20](roadmaps/12-memory-state.md#L132) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L50) · [MS6](roadmaps/12-memory-state.md#L133) · [MS7](roadmaps/12-memory-state.md#L134) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L48) · [MS8](roadmaps/12-memory-state.md#L135) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L48) · [MS11](roadmaps/12-memory-state.md#L136) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L50) · [MS13](roadmaps/12-memory-state.md#L137) · [MS15](roadmaps/12-memory-state.md#L138) · [MS16](roadmaps/12-memory-state.md#L139) · [MS17](roadmaps/12-memory-state.md#L140) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L51) · [MS18](roadmaps/12-memory-state.md#L141) · [MS19](roadmaps/12-memory-state.md#L142) · [MS21](roadmaps/12-memory-state.md#L143) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L50) · [MS22](roadmaps/12-memory-state.md#L144) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L50)

**Слой 13 · 12**

[RP6](roadmaps/13-reporting.md#L89) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L54) · [RP3](roadmaps/13-reporting.md#L90) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L53) · [RP7](roadmaps/13-reporting.md#L91) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L54) · [RP9](roadmaps/13-reporting.md#L92) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L53) → [P19-02](#p19-02) · [RP1](roadmaps/13-reporting.md#L93) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L52) · [RP2](roadmaps/13-reporting.md#L94) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L52) · [RP4](roadmaps/13-reporting.md#L95) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L55) · [RP5](roadmaps/13-reporting.md#L96) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L52) · [RP8](roadmaps/13-reporting.md#L97) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L52) · [RP10](roadmaps/13-reporting.md#L98) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L54) · [RP11](roadmaps/13-reporting.md#L99) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L55) · [RP12](roadmaps/13-reporting.md#L100) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L55)

**Слой 14 · 6**

[EX1](roadmaps/14-external.md#L55) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L77) · [EX2](roadmaps/14-external.md#L56) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L77) · [EX3](roadmaps/14-external.md#L57) · [EX4](roadmaps/14-external.md#L58) · [EX5](roadmaps/14-external.md#L59) · [EX6](roadmaps/14-external.md#L60)

**Слой 15 · 9**

[SV1](roadmaps/15-server.md#L79) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L56) → [V3-P1b](#v3-p1b) · [SV2](roadmaps/15-server.md#L80) → [V3-P1a](#v3-p1a) · [SV3](roadmaps/15-server.md#L81) · [SV4](roadmaps/15-server.md#L82) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L56) → [P18-01](#p18-01) · [SV5](roadmaps/15-server.md#L83) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L57) · [SV6](roadmaps/15-server.md#L84) · [SV7](roadmaps/15-server.md#L85) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L57) · [SV8](roadmaps/15-server.md#L86) · [SV9](roadmaps/15-server.md#L87) [15.12](docs/ROADMAP_STATUS_2026-12-15.md#L56) → [V3-P1b](#v3-p1b)

## Обновление карты

1. Измените [карточки](docs/master_roadmap.json). Сохраняйте ID при изменении статуса. Для связи с архивом укажите массив `legacy` с ключами вида `13:RP9`.
2. Добавьте новые файлы в Git. Из корня репозитория запустите `python -I scripts/master_roadmap.py`. Включите сгенерированный `MASTER_ROADMAP.md` в тот же коммит.
3. Проверьте результат командой `python -I scripts/master_roadmap.py --check`. Для сравнения добавьте `--base` и полный SHA локального базового коммита.

В CI проверяются структура, уникальность ID, исходные файлы, ссылки на определения тестов и совпадение карты с реестром. Проверка карты не запускает код приложения или тесты. Результаты тестов смотрите в [GitHub Actions](https://github.com/Moonwuk/ClueKnot/actions/workflows/ci.yml). Решение о статусе принимает автор изменения при проверке критерия.
