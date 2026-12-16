# Strix proxy injection — bug-bounty header

Добавляет в установленный Strix прокси-слой, который **гарантированно** ставит
обязательный bug-bounty заголовок (по умолчанию `X-Bug-Bounty: MoonWuk`) на
весь HTTP-трафик sandbox'а: shell/curl, Python-скрипты, headless-браузер.

Зачем: Strix сам не добавляет таких заголовков (проверено кодом 1.0.4 и
живым прогоном — журнал на стороне «жертвы» показал 0% покрытие). Единственная
точка, где весь трафик проходит транзитом, — встроенный Caido-прокси внутри
sandbox-контейнера. Через его GraphQL доступны полноценные tamper rules —
это подтверждено на Caido 0.56.0 из образа `strix-sandbox:1.0.0` (end-to-end
запрос через прокси получил заголовок).

## Как это работает

`strix/runtime/caido_bootstrap.py` при старте скана подключается к Caido и
создаёт временный проект. Патч после `selectProject` дополнительно выполняет
те же GraphQL-мутации (тот же транспорт — `session.exec("curl", ...)`):

1. `createTamperRuleCollection` (name `bb-header`);
2. `createTamperRule`:
   - `section: {requestHeader: {operation: {add: {
     matcher: {name: "X-Bug-Bounty"}, replacer: {term: {term: "MoonWuk"}}}}}}`
   - `sources: [INTERCEPT, AUTOMATE, REPLAY]`;
3. `toggleTamperRule(id, enabled: true)`.

Дальше Caido сам переписывает заголовок на каждом запросе — без участия LLM.
Никакие «пожелания» в инструкции больше не нужны и не могут быть «забыты».

Проверено живьём: curl из контейнера с системным прокси → на приёмнике
появился `X-Bug-Bounty`. Заголовок идёт даже если модель о нём не знает.

## Установка

```sh
# 1) установщик (idempotent, с бэкапом и откатом)
python3 -m scripts.install_strix_proxy_patch          # применить
python3 -m scripts.install_strix_proxy_patch --check  # состояние
python3 -m scripts.install_strix_proxy_patch --revert # откатить

# 2) лаунчер экспортирует env и запускает strix
chmod +x ~/.local/bin/strix-bb
~/.local/bin/strix-bb --target http://... -n -m quick
```

Если Strix установлен нестандартно — `STRIX_PACKAGE_PATH=/path/to/strix python3 -m scripts.install_strix_proxy_patch`.

## Переменные окружения

| Переменная | По умолчанию | Смысл |
|---|---|---|
| `STRIX_BB_HEADER` | `X-Bug-Bounty` | имя обязательного заголовка |
| `STRIX_BB_VALUE` | `MoonWuk` | значение заголовка |
| `STRIX_PROXY_MODE` | `inject` | `inject` — добавлять; `off` — выключить |

Правило добавляется только когда заданы **оба** `STRIX_BB_HEADER` и
`STRIX_BB_VALUE` — без них bootstrap идёт как в оригинале (пустой
no-op). Лаунчер `strix-bb` берёт их из `~/.strix/cli-config.json`
(`env`), поэтому конфиг остаётся единственным источником настроек.

## Что НЕ делает этот патч

- Не ограничивает RPS и не режет out-of-scope хосты: Caido tamper rules
  меняют только содержимое запросов. Для жёстких лимитов используйте
  внешний gate (`lab/bb_gate.py` в рабочих заметках) в режимах
  `enforce` (заголовок обязателен, без него 428) / `inject`.
- Не подменяет и не удаляет другие заголовки; правило только добавляет
  целевой (при отсутствии или перезаписи — см. `replacer`, поведение
  Caido: upsert значения).
- Не хранит состояние между сканами: правило живёт во временном проекте
  текущего скана.

## Файлы

- `scripts/install_strix_proxy_patch.py` — инсталлятор патча (apply/check/revert).
- `~/.local/bin/strix-bb` — лаунчер с env (путь указывается при установке).
- `tests/test_install_strix_proxy_patch.py` — 7 тестов на apply/idempotence/revert.

## Версии/ограничения

- Протестировано против Strix **1.0.4** (`caido_bootstrap.py` с якорем
  `select a fresh project`), Caido **0.56.0** (внутри `strix-sandbox:1.0.0`).
- Инсталлятор проверяет сигнатуру функции перед правкой: если апстрим
  изменит код — откажется патчить (exit 1), а не сломает bootstrap.
