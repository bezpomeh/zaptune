# ZapTune Analytics — сбор анонимной статистики (opt-in)

Клиент встроен в `analytics.py` (ZapTune ≥ 1.5.0). События отправляются **только после явного
согласия пользователя** (Настройки → «Аналитика для улучшения ZapTune» → «Разрешить»/«Не отправлять»).
Без согласия события не собираются и не хранятся; при выключении очередь очищается.

## Как это работает по умолчанию (без своего сервера)

1. ZapTune (при согласии пользователя) публикует обезличенные события в публичный MQTT-брокер
   `broker.hivemq.com:8883` (TLS, QoS 1, retained) в приватный топик `zaptune/analytics/k7m2x9q4v1/...`
   (адрес и топик — константы `DEFAULT_MQTT_*` в `analytics.py`, переопределяются
   `ZAPTUNE_ANALYTICS_MQTT_HOST/PORT/TOPIC` или полем `mqtt_topic` в `data/analytics.json`).
2. GitHub Actions workflow `.github/workflows/analytics-collect.yml` каждые 30 минут запускает
   `analytics/collect_mqtt.py`: забирает retained-сообщения, очищает их на брокере, дописывает новые
   события (дедупликация по id) в `analytics/data/events.jsonl` и обновляет `analytics/data/report.txt`
   и `report.json` в репозитории `bezpomeh/zaptune` (ветка main).
3. На ПК пользователя не работает никакой сервер/коллектор: только опциональная отправка пакетов в MQTT.

Отчёт всегда доступен на GitHub: `analytics/data/report.txt` в репозитории.
Если задан HTTP-коллектор (`endpoint`/`ZAPTUNE_ANALYTICS_URL`/`analytics_url`), используется он
(см. раздел «Коллектор» ниже), MQTT при этом не используется.

## Что отправляется
| событие | поля |
|---|---|
| `app_start` | версия, ОС/архитектура, режим движка, админ, активная стратегия, DNS-провайдер/DoH |
| `strategy_applied` | id стратегии (или `orchestra`), причина, оценка |
| `tuning_finished` | причина, отменён/завершён, сколько проверено, лучший id/оценка, применённый id, число повторов после всплесков, топ-5 кандидатов, длительность |
| `monitor_degraded` | оценка, крит./обычн./голос. провалы, id провалившихся проверок (без URL), consecutive |
| `dns_applied` | провайдер DNS, шифрованный ли режим, успех |
| `update_started` | с какой версии на какую |

**Не отправляются**: посещённые сайты/домены, содержимое трафика, пароли, токены, логины, пути
файлов, IP-адреса, имена устройств. Строки с URL/путями и «чувствительные» ключи вырезаются в
`analytics._clean`. Установка идентифицируется случайным UUID (`data/analytics.json`).

## Коллектор
`analytics/collector.py` — stdlib-only HTTP-сервер + SQLite.

```bash
python collector.py --host 0.0.0.0 --port 8787 --db zaptune_analytics.db --token SECRET
```

- `POST /collect` — приём пакетов (schema 1, дедупликация по id события);
- `GET /report?token=SECRET` — текстовая сводка за 14 дней (`&days=30`, `&format=json`): версии,
  ОС, движки, топ применённых стратегий, топ провалившихся проверок, итоги автоподбора, деградации;
- `GET /health`.

Для HTTPS поставьте впереди nginx/caddy с сертификатом. Пример nginx:

```nginx
location /collect { proxy_pass http://127.0.0.1:8787; proxy_set_header X-Forwarded-For ""; }
location /report  { proxy_pass http://127.0.0.1:8787; }
```

## Как включить отправку у пользователей
Адрес коллектора (выбирается в таком порядке):
1. переменная окружения `ZAPTUNE_ANALYTICS_URL` (удобно для развёртывания);
2. поле `endpoint` в `data/analytics.json`;
3. настройка `analytics_url` (POST `/api/settings {"analytics_url": "https://..."}`);
4. константа `DEFAULT_ENDPOINT` в `analytics.py` (можно зашить URL при сборке).

Если адрес не задан — события ждут в локальной очереди (до 300) и никуда не уходят.
Первая отправка — через 30 с после старта, затем раз в 15 минут и при закрытии приложения.

## API ZapTune
- `GET /api/analytics` — статус (согласие, очередь, отправлено, последняя ошибка, превью последних событий);
- `POST /api/analytics/consent {"choice": "on"|"off"}`;
- `POST /api/analytics/flush` — отправить очередь сейчас.
