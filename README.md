# subscope

Passive subdomain enumeration from public data sources.

## Features

- parallel queries to crt.sh, certspotter, hackertarget, rapiddns, anubis, otx
- optional DNS resolution with wildcard-DNS filtering
- `-m/--match` substring filter on results
- standard library only; per-source error reporting

## Usage

```
    python subscope.py example.com
    python subscope.py example.com -r -o subs.json
    python subscope.py example.com -s crtsh,certspotter,otx
    python subscope.py example.com -m api
```

Run `python subscope.py -h` for all options.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 for every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

Reworked from [si9int/Acamar](https://github.com/si9int/Acamar) by SI9INT,
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.
