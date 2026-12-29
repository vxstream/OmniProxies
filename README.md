# OmniProxies

Агрегатор живых VPN-конфигов (VLESS / VMess / Trojan / Shadowsocks / Hysteria2 / TUIC) для запуска по расписанию в GitHub Actions.

Каждые **6 часов** GitHub Actions:

1. Скачивает общие источники из [`sources.txt`](sources.txt) и специализированные под белые списки из [`sources-whitelist.txt`](sources-whitelist.txt) (обычные списки и base64-подписки).
2. Парсит, дедуплицирует и укладывает в бюджет `MAX_ENDPOINTS` (по умолчанию 2500): конфиги из whitelist-источников идут первыми.
3. Резолвит хосты и пробивает TCP/TLS (пинг, джиттер).
4. Проверяет каждый конфиг через **sing-box** (реальный трафик через SOCKS → `ip-api.com`) и определяет **страну выхода**.
5. Размечает конфиги по белым спискам РФ: CIDR-подсети, точные IP, домены (SNI), комбинацию «IP + SNI», а также SNI российских госсервисов.
6. Публикует результат в ветку **`output`** (снимок, перезаписывается при каждом запуске) и прикладывает артефакт.

## Результат (ветка `output`)

Всё лежит в корне ветки `output`:

| Файл | Что внутри |
|---|---|
| `all.txt` | **все** живые конфиги одним списком |
| `all.b64.txt` | то же в base64 (для клиентов, которые просят base64) |
| `servers.json` | полные метаданные каждого сервера |
| `index.json` | сводка: страны, протоколы, теги, источники, пинг |
| `README.md` | человекочитаемая сводка со счётчиками и ссылками |
| `by-country/<CC>.txt` | по стране **выхода** (после проверки через sing-box) |
| `by-proto/<proto>.txt` | по протоколу (`vless`, `vmess`, `trojan`, `ss`, `hysteria2`, `tuic`) |
| `by-kind/<kind>.txt` | по протоколу + транспорту + security (`vless-reality-tcp`, `vless-tls-ws`, `trojan-tcp`, …) |
| `by-tag/ru-gov-sni.txt` | SNI — российские госсервисы (`gosuslugi.ru`, `gov.ru`, `mos.ru`, …) |
| `by-tag/ru-whitelist-both.txt` | IP в CIDR белого списка **и** SNI в списке доменов (самое надёжное при строгом белом списке) |
| `by-tag/ru-whitelist-cidr.txt` | IP сервера попадает в CIDR белого списка РФ |
| `by-tag/ru-whitelist-ip.txt` | IP сервера есть в точном списке IP белого списка |
| `by-tag/ru-whitelist-sni.txt` | SNI входит в список доменов белого списка |
| `by-tag/ru-wl-source.txt` | конфиг из источника, заточенного под белые списки |
| `by-cidr/<cidr>.txt` | по конкретной подсети белого списка, в которую попал IP сервера |

Примеры прямых ссылок (подставьте свой `owner/repo`):

```
https://raw.githubusercontent.com/OWNER/OmniProxies/output/all.txt
https://raw.githubusercontent.com/OWNER/OmniProxies/output/by-country/RU.txt
https://raw.githubusercontent.com/OWNER/OmniProxies/output/by-proto/vless.txt
https://raw.githubusercontent.com/OWNER/OmniProxies/output/by-tag/ru-gov-sni.txt
```

## Как это устроено

```
omniproxies.py            — весь пайплайн (fetch → parse → DNS → TCP/TLS probe → geo → sing-box → classify → write)
sources.txt               — общие источники подписок (одна ссылка на строку, # — комментарий)
sources-whitelist.txt     — источники под белые списки: их конфиги проверяются первыми и получают тег ru-wl-source
data/ru-gov-sni.txt       — суффиксы доменов российских госсервисов для тега ru-gov-sni
.github/workflows/update.yml — workflow: каждые 6 часов, плюс workflow_dispatch и push в main
scripts/publish.sh        — публикация результата в ветку output
requirements.txt          — aiohttp
```

Белые списки тянутся при каждом запуске из
[hxehex/russia-mobile-internet-whitelist](https://github.com/hxehex/russia-mobile-internet-whitelist):
`cidrwhitelist.txt`, `ipwhitelist.txt`, `whitelist.txt` (домены/SNI).

## Настройка

- **Источники** — правьте `sources.txt`, коммитьте в `main`: workflow перезапустится сам.
- **Гос-SNI** — правьте `data/ru-gov-sni.txt`.
- **Расписание** — `cron: "0 */6 * * *"` в `.github/workflows/update.yml`.
- **Тюнинг** — переменные окружения в `env:` workflow: `TCP_CONCURRENCY`, `SINGBOX_CONCURRENCY`, `SINGBOX_BUDGET_MIN`, `GEO_BATCH_DELAY` и т.д.
- **Свой запуск** — кнопка **Run workflow** во вкладке Actions.
- **Локальный запуск**:

```bash
pip install -r requirements.txt
python omniproxies.py          # результат в dist/, кэши в state/
```

Локально sing-box скачивается автоматически (или ищется в `PATH` / `bin/`), в Actions он ставится отдельным шагом.
