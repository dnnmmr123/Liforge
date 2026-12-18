# li-forge

Лёгкий OSINT-пайплайн на чистом Python (без внешних зависимостей) для работы с выгрузками профилей (LinkedIn / CSV / JSON / JSONL), генерации email/handle-кандидатов, пассивного сбора данных по домену и хранения истории/кэша в SQLite.

## Возможности
- **Импорт и фильтрация:** загрузка `.csv`, `.json` и `.jsonl` с поддержкой `known_email` для автоопределения доминирующего шаблона, фильтрация по ролям (`--role-filter`), исключениям (`--exclude`) и порогу уверенности (`--min-confidence`).
- **Парсинг имён:** транслитерация кириллицы, удаление титулов (`Dr`, `PhD`, `MBA` и др.), обработка составных фамилий и приставок (`van`, `de`, `al` и др.).
- **Источники (`--sources`):**
  - `dorks` — поисковые дорки (LinkedIn X-Ray, GitHub, утечки документов, пасты, конфиги).
  - `github` — целенаправленные запросы для GitHub Code/Org OSINT (`org:`, конфиги, CI/CD, ссылки на домен).
  - `doh` — DNS-over-HTTPS для записей SPF, DMARC и MX с определением почтового провайдера.
  - `crtsh` — поиск поддоменов через Certificate Transparency (`--limit-crtsh`).
  - `rdap` — регистрационные метаданные домена (NS, регистратор, статусы).
- **Кэш и аудит в SQLite:** HTTP-кэш с TTL, повторами и `Retry-After` (`--cache-ttl`, `--no-cache`), таблицы `persons`, `candidates`, `findings`, `http_cache` и журнал запусков `audit_runs` (`--audit-diff`).
- **Режим проверки:** `--dry-run` для валидации входа, шаблонов и источников без записи в БД и экспорта.
- **Экспорт:** JSON (`--out-json`), CSV (`--out-csv`), Markdown-отчёт (`--out-md`) и список уникальных кандидатов построчно (`--out-emails`).

## Использование

```bash
# Проверка входа и шаблонов без записи в БД
python3 main.py -i employees.csv -c "Acme Corp" -d acme.com --dry-run

# Разведка домена по всем источникам + Markdown-отчёт
python3 main.py -c "Acme Corp" -d acme.com \
  --sources dorks,github,doh,crtsh,rdap \
  --out-json report.json \
  --out-md report.md

# Полный пайплайн с фильтрацией, CSV и списком кандидатов
python3 main.py -i employees.csv -c "Acme Corp" -d acme.com \
  --role-filter "security|devops|sre" \
  --min-confidence 0.6 \
  --out-json report.json \
  --out-csv candidates.csv \
  --out-emails emails.txt \
  --out-md report.md

# Просмотр истории запусков и изменений (audit_runs)
python3 main.py --audit-diff --db li_forge.sqlite3
