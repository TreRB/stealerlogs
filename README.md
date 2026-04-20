# valtik-stealerlogs

> Unified parser library for infostealer log dumps.
> Read every major family with one API. Ship to SQLite, JSONL, or CSV.

**Families supported:** Redline, Vidar, Raccoon, LummaC2, StealC, ACRStealer, Rhadamanthys, MetaStealer.

Maintained by [Valtik Studios](https://valtikstudios.com).

---

## Disclaimer

**For legitimate security analysis only.** This library parses the *structure* of
infostealer dumps. It does not fetch, download, redistribute, or weaponize any
data. Users must comply with applicable law regarding the possession, handling,
and sharing of stolen credential data. Typical authorized use-cases:

- Threat intelligence work against a feed you are licensed to process
- Incident response / DFIR on logs recovered from your own estate
- Academic research under an ethics review
- Customer breach notifications where you have a legal basis to analyze the data

**You are responsible for the data you feed this tool.** If you are not
licensed to possess it, do not feed it. No fixtures bundled with this library
contain real victim data.

---

## Install

```bash
pip install valtik-stealerlogs
```

Or from source:

```bash
git clone https://github.com/valtikstudios/valtik-stealerlogs
cd valtik-stealerlogs
pip install -e '.[dev]'
pytest -v
```

Requires Python 3.10+. Runtime deps: `click`, `rich`. Nothing else.

---

## Why

Every researcher who touches a stealer-log corpus ends up writing the same 600
lines of parser code: eight families, slightly different folder structures,
subtly different encodings, one `CC.txt` instead of `Cards.txt`, one layout
that uses tabs and another that uses colons. This library normalizes all of
that behind one function call and a stable schema.

```python
from stealerlogs import parse, to_sqlite

entry = parse("./suspect-log-folder")
to_sqlite([entry], "corpus.db")
```

---

## CLI

```text
$ stealerlogs --help

Usage: stealerlogs [OPTIONS] COMMAND [ARGS]...

  valtik-stealerlogs: unified parser for infostealer log dumps. For
  legitimate security analysis only.

Commands:
  detect   Identify the stealer family from folder structure.
  export   Dump every entry in the DB to jsonl or credentials-csv.
  ingest   Parse every log at PATH and store them into SQLite DB.
  parse    Parse a single log folder and emit JSON to stdout.
  search   Query a previously ingested SQLite DB.
  stats    Print corpus stats: families, counts, freshness.
```

### Examples

```bash
# detect the family of an unknown folder
stealerlogs detect ./suspect-folder

# parse one log, emit JSON
stealerlogs parse ./log --family redline --pretty > entry.json

# ingest a whole dump directory (or .zip) into SQLite
stealerlogs ingest ./logs-2026-04/ logs.db

# search by email / domain / victim
stealerlogs search logs.db --email admin@company.com
stealerlogs search logs.db --domain example.com
stealerlogs search logs.db --victim DESKTOP-ABC123

# dump everything out
stealerlogs export logs.db --format jsonl -o corpus.jsonl
stealerlogs export logs.db --format csv   -o creds.csv

# quick corpus health check
stealerlogs stats logs.db
```

---

## Python API

### Parse

```python
from stealerlogs import parse, parse_batch, detect_family

# auto-detect
entry = parse("/path/to/log/folder")

# force a family
entry = parse("/path/to/log/folder", family="redline")

# batch-parse a directory tree or a ZIP
for entry in parse_batch("/path/to/dump.zip"):
    process(entry)

# family detection alone
family = detect_family("/path/to/log/folder")
```

### Store

```python
from stealerlogs import to_sqlite, to_jsonl

to_sqlite(entries, "logs.db")
to_jsonl(entries, "logs.jsonl")
```

### Search

```python
from stealerlogs.search import Searcher

with Searcher("logs.db") as s:
    hits = s.by_email("admin@example.com")
    hits = s.by_domain("example.com")
    entries = s.by_victim_id("DESKTOP-ABC123")
    hits = s.by_url("https://login.example.com/")
    stats = s.stats()
```

---

## Schema

`StealerLogEntry` is a normalized dataclass that all parsers return:

| field               | type                | description                                       |
|---------------------|---------------------|---------------------------------------------------|
| `family`            | `str`               | one of `redline`, `vidar`, `raccoon`, `lummac2`, `stealc`, `acrstealer`, `rhadamanthys`, `metastealer` |
| `log_id`            | `str`               | stable 16-char SHA256 prefix of the folder path |
| `captured_at`       | `datetime \| None`  | timestamp parsed from the log banner              |
| `victim_id`         | `str \| None`       | hostname / username / machine GUID                |
| `os`                | `str \| None`       | `Windows 10 Pro`, etc.                            |
| `country`           | `str \| None`       | ISO country name as reported in the log           |
| `ip`                | `str \| None`       | victim WAN IP as reported in the log              |
| `credentials`       | `list[Credential]`  | url / username / password / browser / source_file |
| `cookies`           | `list[Cookie]`      | domain / name / value / expires / flags / browser |
| `autofills`         | `list[Autofill]`    | name / value                                      |
| `wallets`           | `list[Wallet]`      | wallet_type / file_path / seed_phrase             |
| `files`             | `list[File]`        | path / size / kind (ssh_key / password_doc / ...) |
| `telegram_sessions` | `list[str]`         | paths to `.session` / `tdata` folders             |
| `discord_tokens`    | `list[str]`         | raw tokens found under discord dirs               |
| `system_info`       | `dict[str, str]`    | flattened key/value from the system banner        |
| `source_path`       | `str`               | original folder path                              |
| `parse_errors`      | `list[str]`         | non-fatal errors collected per-file               |

### SQLite tables

- `entries` indexed by `family`, `victim_id`, `country`
- `credentials` indexed by `url`, `email`, `domain` (fast lookups)
- `cookies` indexed by `domain`
- `autofills`, `wallets`, `files`, `telegram_sessions`, `discord_tokens`

All timestamps stored in ISO-8601 UTC.

---

## Family notes

| family         | system file        | password file          | notable signal                  |
|----------------|--------------------|------------------------|---------------------------------|
| redline        | `System.txt` / `UserInformation.txt` | `Browsers/<B>/Passwords.txt` | hierarchy under `Browsers/`     |
| vidar          | `information.txt`  | `passwords.txt` (lowercase) | lowercase filenames              |
| lummac2        | `System.txt` with `Lumma Stealer Report` banner | `Passwords/<B>_Passwords.txt` | dedicated `Passwords/` dir      |
| stealc         | `system_info.txt`  | `passwords.txt`        | flat layout at root             |
| raccoon        | `machineinfo.txt`  | `pws.txt`              | `--- BrowserCookies ---` blocks |
| acrstealer     | `System.txt` / `Readme.txt` | any `*Password*.txt` | `ACRStealer` in banner          |
| rhadamanthys   | `machine.txt`      | `Logins/<Browser>.txt` | `Logins/` dir name              |
| metastealer    | `System.txt`       | `Passwords.txt` + `CC.txt` | flat layout with `CC.txt`       |

Parsers are deliberately forgiving: unknown fields are preserved in
`system_info`, bad bytes fall through multiple encodings, and per-file errors
are recorded in `parse_errors` instead of aborting the whole run.

---

## License

MIT. Copyright (c) 2026 Valtik Studios LLC.
