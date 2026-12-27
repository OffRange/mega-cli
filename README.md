# MEGA CLI

Eine CLI-Anwendung im Rahmen des Softwareprojekt-Moduls an der Hochschule Mittweida.

`mega-cli` ist ein Kommandozeilen-Client für [MEGA](https://mega.io). Die MEGA-API wird direkt angtesprochen,
Login, Ende-zu-Ende-Verschlüsselung sowie Up- und Download sind nach Aufgabenstellung selbst zu implementieren, ohne das
offizielle SDK.

## Voraussetzungen

- Python >= 3.13
- [uv](https://docs.astral.sh/uv/) (empfohlen) **oder** pip >= 25.1

## Installation

```bash
git clone <repo-url>
cd mega-cli
```

### Mit uv (empfohlen)

```bash
uv sync --all-groups
```

`uv sync` legt die virtuelle Umgebung in `.venv/` an und installiert alle Abhängigkeiten, inklusive der
Entwicklungswerkzeuge, exakt in den Versionen aus `uv.lock`.

### Mit pip

```bash
python3.13 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -U pip
pip install -e . --group dev
```

`--group dev` installiert die Entwicklungswerkzeuge und benötigt pip >= 25.1. Hinweis: pip ignoriert
`uv.lock`, die Versionen können daher von denen mit uv abweichen.

## Entwicklung

Für Tests, Formatierung und Typprüfung gibt es folgende `make`-Befehle:

| Befehl        | Beschreibung                                                     |
|---------------|------------------------------------------------------------------|
| `make test`   | Führt alle Tests aus                                             |
| `make lint`   | Prüft Code-Stil und Typisierung                                  |
| `make format` | Prüft die Codeformatierung (ohne Änderungen vorzunehmen)         |
| `make check`  | Führt alle Prüfungen aus (`test`, `lint`, `format`)              |
| `make fix`    | Formatiert den Code und behebt automatisch behebbare Lint-Fehler |

### Vor jedem Push / Pull Request

```bash
make fix     # Code automatisch formatieren und korrigieren
make check   # Sicherstellen, dass alle Prüfungen bestehen
```

Verbleibende Fehler aus `make check` müssen manuell behoben werden

### Sprache

Die Entwicklung erfolgt auf **Englisch**, damit Code und Ausgaben einheitlich zu Bibliotheken wie `typer` passen,
die bereits englische Hilfe- und Fehlertexte erzeugen. Das gilt für:

- Code (Variablen-, Funktions- und Klassennamen)
- Kommentare und Docstrings
- Commit-Messages (ggf. Branch-Namen)
- Alle Ausgaben für Nutzer (CLI-Meldungen, Hilfetexte, Fehlermeldungen)

Nur die Projektdokumentation (z. B. diese README), Issues, PRs sind auf Deutsch

## Verwendung

```bash
uv run mega-cli          # mit uv
mega-cli                 # in der aktivierten venv
python -m mega_cli       # alternativ
```

`uv run mega-cli login user@example.com` meldet dich an und speichert die Session.
Ohne E-Mail fragt die CLI danach. Die Passworteingabe bleibt verborgen.
Mit `uv run mega-cli logout` beendest du die Session und entfernst die lokal gespeicherten Zugangsdaten.

`uv run mega-cli ls` listet den Inhalt des Cloud Drive auf. Mit `mega-cli ls /Fotos` wählst du einen Ordner.
`-l` zeigt die Handles, `-R` auch alle Unterordner. Beide Optionen lassen sich kombinieren.
Die Spalte `Created` zeigt die Erstellungszeit des MEGA-Nodes in lokaler Zeit.

### Exit-Codes

Bei Fehlern gibt `mega-cli` eine einzeilige Meldung auf stderr aus und beendet sich mit einem der folgenden
Exit-Codes. Skripte könnten sich potentiell auf diese Werte verlassen; eine Änderung gilt als Breaking Change.
Mit `--verbose` werden zusätzlich der Traceback und der betroffene API-Befehl angezeigt.

| Code | Bedeutung          | Typische Ursachen                                                                                                                                                                 |
|------|--------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `0`  | Erfolg             |                                                                                                                                                                                   |
| `1`  | Allgemeiner Fehler | Interner MEGA-Fehler (`EINTERNAL`, `EFAILED`), abgelehnte Anfrage (`EARGS`), unerwartete Antwort, Probleme mit der gespeicherten Session oder dem OS-Keyring, unbekannte Fehler   |
| `2`  | Usage-Fehler       | Ungültige Argumente oder Optionen                                                                                                                                                 |
| `3`  | Authentifizierung  | Nicht eingeloggt, Session abgelaufen (`ESID`), falsche E-Mail oder falsches Passwort, Zugriff verweigert (`EACCESS`), Zwei-Faktor-Authentifizierung erforderlich (`EMFAREQUIRED`) |
| `4`  | Nicht gefunden     | Ressource existiert nicht (`ENOENT`)                                                                                                                                              |
| `5`  | Quota              | Speicher-Quota überschritten (`EOVERQUOTA`)                                                                                                                                       |
| `6`  | Netzwerk           | Verbindungsfehler, HTTP-Fehlerstatus, MEGA vorübergehend nicht erreichbar (`EAGAIN`), zu viele Anfragen (`ERATELIMIT`), abgelehnte Hashcash-Lösung                                |

### Geplante Befehle & Struktur

siehe [STRUCTURE.md](STRUCTURE.md)

## Quellen

- [MEGA SDK](https://github.com/meganz/sdk)
- [MEGA Webclient](https://github.com/meganz/webclient)
- [mega-rs](https://github.com/Hirevo/mega-rs)
- [go-mega](https://github.com/t3rm1n4l/go-mega)
