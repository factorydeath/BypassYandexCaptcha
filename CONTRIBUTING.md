# Contributing

## Setup

```bash
make dev
```

This creates `./venv` and installs the package in editable mode with the dev
extras (`pytest`, `ruff`, `mypy`).

## Checks

```bash
make lint        # ruff check
make typecheck   # mypy
make test        # offline suite
```

Live tests hit the real service and are opt-in:

```bash
make live
YANDEXCAPTCHA_LIVE=1 pytest tests/test_live_site.py -q
```

## Pull requests

- Keep changes focused and match the existing style.
- Add or update tests for behaviour changes.
- Keep `ruff` and `mypy` clean and the offline suite green.
- Update [`CHANGELOG.md`](CHANGELOG.md) for user-visible changes.

## Bug reports

Include the Python version, the exact command or call, the full traceback, and
whether `yandexcaptcha doctor --url …` passes.
