# Проверяемые свойства защиты

Каждая строка задаёт наблюдаемое поведение и указывает проверку на синтетических данных. Команда `python scripts/code_map.py --check` сверяет локальные ссылки и имена функций с исходниками. За пределами указанных путей действуют [ограничения модели угроз](THREAT_MODEL.md).

| ID | Ожидаемое поведение | Реализация | Регрессионный тест |
|---|---|---|---|
| S01 | При ошибке числового параметра основной процесс возвращает код 2 до создания каталога и не выводит значение | [CLI](../moonmcp/__main__.py), [`validate_config`](../moonmcp/config.py) | [`test_configuration_rejected_before_creation`](../tests/test_safeguard.py) |
| S02 | В режиме владельца POSIX проверяемые файлы закрыты для остальных. Общая запись запрещена и в обычном режиме | [`check_journal_root`](../moonmcp/persistence.py) | [`test_permissions_and_settings`](../tests/test_safeguard.py) |
| S03 | Ссылка вместо проверяемого файла настроек или служебного файла вызывает отказ до создания основной базы | [Хранилище](../moonmcp/persistence.py) | [`test_settings_and_sidecar_links_fail_before_open`](../tests/test_safeguard.py) |
| S04 | Клиент не может сам подтвердить урок. Автоматическая подборка исключает непроверенные уроки | [MCP](../moonmcp/families/memory.py), [`MemoryStore`](../moonmcp/memory.py) | [`test_mcp_client_cannot_assert_review_or_inject_automatic_lessons`](../tests/test_safeguard.py) |
| S05 | Предложенная клиентом редакция не получает доверие действующей проверенной записи. История сохраняется | [Память](../moonmcp/memory.py) | [`test_conflicting_submission_does_not_inherit_owner_trust`](../tests/test_safeguard.py), [`test_legacy_trust_is_read_conservatively_without_rewriting_history`](../tests/test_safeguard.py) |
| S06 | Типовые секреты скрыты в проекции экспорта и сообщениях собственного логгера. Оригиналы остаются прежними | [`redact`](../moonmcp/redaction.py), [`export_copy`](../moonmcp/report/privacy.py) | [`test_private_text_in_exports_and_logging`](../tests/test_safeguard.py), [`test_redact_exception_details`](../tests/test_safeguard.py) |
| S07 | При включённом перечне версий читатель проверяет именно возвращаемые байты. Неоднозначный перечень отклоняется | [`read_note`](../moonmcp/note_sources.py) | [`test_note_policy_applies_to_the_bytes_read`](../tests/test_safeguard.py), [`test_bad_note_policy_is_closed`](../tests/test_safeguard.py) |
| S08 | Восстановление сверяет отдельный эталон, требует новый каталог и не принимает неполную копию | [`copy_journal`](../moonmcp/safeguard.py) | [`test_round_trip_after_stop_and_no_overwrite`](../tests/test_safeguard.py), [`test_fail_before_creating_restored_files`](../tests/test_safeguard.py) |
| S09 | Служебные файлы препятствуют копированию. Незавершённый результат закрыт для штатного открытия | [Копирование](../moonmcp/safeguard.py), [Хранилище](../moonmcp/persistence.py) | [`test_cold_copy_rejects_sidecars_and_unfinished_output`](../tests/test_safeguard.py) |
| S10 | Пропажу сохранённого сегмента обнаруживает сверка с контрольной суммой, хранящейся отдельно | [`audit_checkpoint`](../moonmcp/safeguard.py) | [`test_frozen_audit_includes_rotated_files`](../tests/test_safeguard.py) |
| S11 | Неожиданное описание источника сводки блокирует чтение у него. Независимый источник остаётся доступен | [`Federation`](../moonmcp/reader_federation.py) | [`test_drift_never_leaks_data_or_disables_healthy_peer`](../tests/test_reader_federation.py) |
| S12 | Выдача сводки перепроверяет разрешение и расходует лимит атомарно | [`AgentAccess`](../moonmcp/journal_access.py) | [`test_spend_rechecks_after_authorization_and_is_atomic`](../tests/test_journal_access.py) |
| S13 | Удаление производных данных требует подтверждения неизменившегося плана | [`expire`](../moonmcp/report_retention.py) | [`test_prune_dry_run_change_then_confirm`](../tests/test_journal_safety.py) |
| S14 | Клиент не может изменить разрешения, подменить исключения или восстановить права из журнала | [Политика владельца](../moonmcp/owner_scope.py), [контекст](../moonmcp/context.py) | [Проверки политик и отказа через stdio](../tests/test_owner_scope.py) |

## Как перепроверить

```sh
python scripts/code_map.py --check
python -m pytest -q tests/test_owner_scope.py tests/test_safeguard.py tests/test_journal_safety.py tests/test_reader_federation.py tests/test_journal_access.py
```

В [CI](../.github/workflows/ci.yml) проверяется появление отдельного файла CycloneDX. [Проверка установленного wheel](../scripts/mcp_smoke.py) на обеих поддерживаемых ветках SDK включает попытку клиентской записи с `curated` и проверку пустой памяти после отказа. Для [выпуска](../.github/workflows/release.yml) проверка прав и синтаксиса дополняется сверкой аттестаций только при фактической поставке. Подробности и критерии приёмки приведены в [дорожной карте](SECURITY_ROADMAP.md).
