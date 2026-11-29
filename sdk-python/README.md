# driped-audit

Python 3.10+ SDK with only standard-library runtime code. Install alongside
`driped-verify` and use the context manager to flush buffered events:

```python
from driped_audit import DripedAudit

with DripedAudit(
    api_key="drp_live_...",
    log="acme-01234567",
    mode="hosted",
    source="billing-worker",
) as audit:
    handle = audit.log({
        "actor": "billing-worker",
        "action": "invoice.read",
        "resource": "invoice/123",
        "ts": 1_700_000_000_000,
    })
    receipt = handle.final()
```

Events flush in requests of at most 100, with retry/backoff and receipt
verification via `driped-verify`.
