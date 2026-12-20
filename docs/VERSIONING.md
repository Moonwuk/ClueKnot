# Версии и обновление ClueKnot

Номер версии берётся из файла [moonmcp/_version.py](../moonmcp/_version.py). Он задаёт версию исходников и метаданные пакета. GitHub Actions собирает wheel и sdist для каждого коммита, доставленного в main. В имени артефакта указан полный SHA коммита. Версия такой сборки имеет формат Python PEP 440, например 0.2.0rc3.dev210+g<полный SHA>. Счётчик берётся из истории первой родительской ветки. Артефакты скачиваются из CI.

Для выпуска сопровождающий выбирает номер по правилам SemVer с суффиксами предварительного выпуска в формате PEP 440, добавляет в CHANGELOG заголовок с той же версией и запускает существующий процесс выпуска тегом v<версия>. Сборка проверяет соответствие тега коммиту, версии и CHANGELOG. В стабильном пакете полный SHA сохраняется в сведениях о сборке.

## Как отличить старые копии

В Hermes вызовите server_status и сохраните поля runtime.build.commit и runtime.build.fingerprint. У сборки CI также будет уникальная версия. У рабочей копии будут видны коммит и признак локальных изменений. Старый экспорт без Git можно отличить по отпечатку файлов пакета. Идентификатор фиксируется при загрузке диагностики в серверном процессе.

Для `doctor` используйте тот же интерпретатор, что и Hermes. Она покажет фактический путь загруженного пакета, Python, команды `moonmcp` и `clueknot` в PATH, метаданные пакета и другие копии в известных каталогах. Для дополнительных каталогов передайте --checkout с путём к корню копии. Команда не запускает найденные программы. Пути видны только в локальной диагностике.

    python -m moonmcp doctor
    python -m moonmcp doctor --running-fingerprint FINGERPRINT

Во второй команде подставьте отпечаток, который вернул работающий сервер. Отличие от текущего отпечатка на диске даёт restart_required. После перезапуска клиента ещё раз сравните runtime.build в server_status.

## История обновлений

Один раз создайте отдельный каталог с доступом только для владельца. Снимите показания до и после обновления, используя один абсолютный путь к файлу истории.

    python -m moonmcp doctor --history /path/to/private/versions.json --record

Команда хранит до 40 наблюдений и пропускает повторы подряд. История показывает последнюю отличающуюся сборку. При наличии обеих чистых ревизий в местном Git doctor перечислит изменившиеся файлы и отметит изменения кода хранения. Для совместимости данных используется статус unverified. Даже одинаковый список файлов не удостоверяет состояние рабочих баз. Перед обновлением с изменениями хранения проверьте CHANGELOG и сделайте [холодную копию](SECURITY_ROADMAP.md). Для проверки отката можно восстановить копию в отдельный каталог и запустить предыдущую сборку на ней.

## Переход с MoonMCP на ClueKnot

Переименование проекта не требует переноса данных. Пакет и модуль Python по-прежнему называются `moonmcp`. Старые команды и их параметры сохранены. Новая команда `clueknot` предназначена для локальной диагностики. Она появляется при установке обновлённого пакета в нужное окружение. В режиме editable одного обновления файлов Git для этого недостаточно.

1. До обновления сохраните [холодную копию](SECURITY_ROADMAP.md) и запишите версию из `moonmcp --version`. Если явно задан `MOONMCP_STATE_DIR`, сохраните `state.location_id` из `moonmcp doctor`.
2. Оставьте прежними настройки Hermes и OpenCode, имена команд, каталог установки, переменные `MOONMCP_*` и путь к журналу. По умолчанию журнал остаётся в `~/.hermes/moonmcp_state`. Независимые журналы клиентов остаются раздельными.
3. После обновления сравните номера в `clueknot --version` и `moonmcp --version`. Префикс старой команды остаётся `MoonMCP`. Запустите `clueknot validate-config` и `clueknot doctor` из того же окружения. Если вы фиксировали `state.location_id`, проверьте его совпадение. Этот идентификатор отражает путь. Для проверки записей используйте [сравнение снимков](JOURNAL_HANDOFF.md).
4. Если журнал выглядит пустым или идентификатор изменился, остановитесь и проверьте окружение клиента и путь. Не копируйте отдельные файлы базы поверх другого журнала.

`clueknot` без аргументов выводит справку. Эта команда не запускает MCP-сервер. Имена в старых экспортированных файлах и ссылки Obsidian сохраняются.

## Upgrading from MoonMCP

ClueKnot keeps the `moonmcp` distribution, Python imports, server command, client configuration and `MOONMCP_*` variables. Keep the existing installation path and journal. The default remains `~/.hermes/moonmcp_state`. Separate client journals stay separate.

- Before upgrading, make a cold backup. Record `moonmcp --version` and, for an explicit `MOONMCP_STATE_DIR`, the `state.location_id` from `moonmcp doctor`.
- Install the updated package in the original environment. Editable installs also need their console scripts refreshed after a Git update.
- Compare the version numbers from `clueknot --version` and `moonmcp --version`. The latter keeps its MoonMCP label. Run `clueknot validate-config` and compare the location ID from `clueknot doctor` if you recorded one. The ID identifies the directory. Use [journal snapshots](JOURNAL_HANDOFF.md) to compare saved records.
- If the ID changed or records seem missing, stop and check the client environment and directory before writing anything. Do not copy individual database files between journals.

The `clueknot` command only handles local diagnostics. Running it without arguments prints help. Keep the original MCP command in existing client configurations.

### Release maintainers

Before the next release, check the [PyPI Trusted Publisher](https://docs.pypi.org/trusted-publishers/adding-a-publisher/) for the existing distribution. The repository is now `Moonwuk/ClueKnot`. The workflow remains `release.yml` and the GitHub environment remains `pypi`. This name change needs no release tag.
