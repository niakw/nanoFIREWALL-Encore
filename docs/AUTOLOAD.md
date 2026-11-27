# Payload Manager autoload contract — 2026-11-27

Reference implementation reviewed: [itsPLK/ps5-payload-manager @ 3f881e8e569eba3054d1784a1962439b2eee92c](https://github.com/itsPLK/ps5-payload-manager/tree/3f881e8e569eba3054d1784a1962439b2eee92c).

## What Payload Manager actually does

The current autoload implementation parses `/data/pldmgr/autoload.txt` once, then executes the resulting sequence **from top to bottom**. A line `!<milliseconds>` is a delay entry. After an ordinary payload launch attempt, the worker also waits about 500 ms before advancing.

Most importantly, **a failed payload launch does not stop the sequence**. The worker records an `f` outcome, logs the failure, waits, and continues to the next entry. This means a nanoSuite installation cannot infer “nanoFirewall is active” merely because nanoDNS launched later.

Source: [src/autoload.c](https://github.com/itsPLK/ps5-payload-manager/blob/3f881e8e569eba3054d1784a1962439b2eee92c/src/autoload.c).

## nanoSuite recommendation

The suite archive does **not** modify `autoload.txt`. After both standalone components are independently qualified and installed, the recommended user-managed sequence is:

```text
local/nanofirewall
!1000
local/nanodns
```

The delay is a conservative startup separation, not a security guarantee and not yet hardware-qualified. Users should edit/reorder the sequence through Payload Manager rather than by an installer.

## Security consequence

If nanoFirewall fails to launch, Payload Manager can still start nanoDNS. Therefore these states are distinct:

- **DNS protected**: nanoDNS is running and its own policy is healthy.
- **Route isolation verified**: nanoFirewall has independently reached VERIFIED.
- **nanoSuite strict**: both components are healthy and nanoFirewall VERIFIED; this must not be inferred from autoload completion alone.

No future nanoSuite UI/documentation may present a successful autoload sequence as proof of strict isolation.

## Coordination direction

Standalone nanoDNS must keep working without nanoFirewall. Standalone nanoFirewall must not depend on nanoDNS.

The resident nanoFirewall candidate now publishes the versioned read-only status contract from [STATUS_CONTRACT.md](STATUS_CONTRACT.md) through `src/ps5_runtime_io.*`. Records are boot-bound, PID/freshness/sequence checked and atomically replaced; a publication failure removes the previous status so a stale VERIFIED record is not deliberately left visible. nanoDNS remains independent and does **not** consume this contract yet. The status path itself is not hardware-qualified until the resident console gate is completed.

## No automatic autoload edits

The installer/ZIP must never:
- add/remove/reorder unrelated payloads;
- enable Payload Manager autoload;
- overwrite the user's existing autoload list;
- inject an unreviewed delay;
- infer that `local/nanofirewall` or `local/nanodns` is safe merely because the slot exists.

The package is file installation only. Autoload remains an explicit user action.
