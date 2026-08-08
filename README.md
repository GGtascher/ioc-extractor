# IOC Extractor

IOC Extractor is a lightweight Flask application that finds common indicators of compromise in `.txt` and `.log` files. Processing happens in memory; uploaded files are not saved.

## Features

- Extracts IPv4, IPv6, URLs, domains, email addresses, MD5, SHA1, and SHA256
- Validates IP addresses, normalizes values, and removes duplicates
- Groups results by IOC type and shows a total count
- Downloads findings as formatted JSON
- Responsive, accessible dark interface with no JavaScript framework
- Rejects unsupported extensions and files larger than 5 MB

## Quick start

Python 3.10 or newer is recommended.

```bash
python -m venv .venv
```

Activate the environment:

```bash
# Windows
.venv\Scripts\activate

# macOS / Linux
source .venv/bin/activate
```

Install and run:

```bash
pip install -r requirements.txt
flask --app app run --debug
```

Open `http://127.0.0.1:5000` in a browser.

## Tests

```bash
python -m unittest discover -s tests -v
```

## JSON format

Exports contain a generation timestamp, total count, and findings grouped by type.

```json
{
  "generated_at": "2026-01-01T12:00:00+00:00",
  "total": 1,
  "findings": {
    "IPv4": ["192.0.2.10"]
  }
}
```

## Screenshots

Place project screenshots in [`screenshots/`](screenshots/). The folder includes capture guidance for contributors.

## Security notes

IOC Extractor is intended for defensive analysis. Files are decoded as UTF-8 with invalid bytes replaced and are processed only in application memory. For an internet-facing deployment, run Flask behind a production WSGI server and add the controls appropriate for your environment.

## License

Released under the [MIT License](LICENSE).
