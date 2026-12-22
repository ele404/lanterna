# Adding a parser

1. Create `lanterna/ingest/<tool>.py` exposing:

```python
from ..models import Host, ParseResult, Service

def parse(raw: str) -> ParseResult:
    result = ParseResult()
    # ... fill result.hosts / result.findings / result.credentials
    # ... append a string to result.warnings for anything you cannot read
    return result
```

2. Register it in `lanterna/ingest/__init__.py`:

```python
from . import <tool>
PARSERS = { ..., "<tool>": <tool>.parse }
```

3. Add it to the CLI choices in `lanterna/cli.py` (`--tool`).
4. Drop a **synthetic** sample under `tests/data/` and write a test.

## Rules for parsers

- Prefer structured input (XML/JSON) over regex.
- Never touch the database (that is `state.py`’s job).
- Never crash on messy input: skip and warn.
- Use only synthetic/lab data in tests (no real IPs, hosts, or credentials).

The state contract (`models.py`) absorbs new parsers without changing anything
downstream: the rule engine and the report keep working unchanged.
