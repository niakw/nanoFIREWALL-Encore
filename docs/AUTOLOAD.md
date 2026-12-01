# Payload Manager autoload contract — 2026-11-27

Reference Payload Manager implementation reviewed: [itsPLK/ps5-payload-manager @ 3f881e8e569eba3054d1784a1962439b2eee92c](https://github.com/itsPLK/ps5-payload-manager/tree/3f881e8e569eba3054d1784a1962439b2eee92c). Recommended exploit/autoload front end: [itsPLK/ps5-webkit-autoloader](https://github.com/itsPLK/ps5-webkit-autoloader), whose current README documents firmware 3.00–13.60 support and automatic Payload Manager launch when no manual `autoload.txt` is present.

## What Payload Manager actually does

The current autoload implementation parses `/data/pldmgr/autoload.txt` once, then executes the resulting sequence **from top to bottom**. A line `!<milliseconds>` is a delay entry. After an ordinary payload launch attempt, the worker also waits about 500 ms before advancing.

Most importantly, **a failed payload launch does not stop the sequence**. The worker records an `f` outcome, logs the failure, waits, and continues to the next entry. This means a nanoSuite installation cannot infer “nanoFirewall is active” merely because nanoDNS launched later.

Source: [src/autoload.c](https://github.com/itsPLK/ps5-payload-manager/blob/3f881e8e569eba3054d1784a1962439b2eee92c/src/autoload.c).

## Recommended boot path

The archive does **not** modify Payload Manager or WebKit Autoloader configuration. The validated firmware-13.60 evidence is for **manual resident launch**. If the user chooses autoload, the preferred user-managed chain is:

```text
PS5 WebKit Autoloader
  -> exploit / jailbreak
  -> Payload Manager
       1. local/nanofirewall
       2. !1000        # optional startup separation
       3. local/nanodns
       4. other resident payloads...
```

Place **`local/nanofirewall` first in Payload Manager's Autoload list**. This minimizes the post-jailbreak interval before the available packet/routing policy is installed. It does not protect traffic generated before the exploit/jailbreak or before Payload Manager starts nanoFirewall.

The optional delay is startup separation only, not a security guarantee. nanoDNS is optional. If it is installed, keeping it after nanoFirewall is preferred so the DNS layer starts after the packet/routing layer.

Use one autoload authority for nanoFirewall. When WebKit Autoloader is being used to launch Payload Manager, do not also add a duplicate nanoFirewall ELF to a separate `/data/ps5_autoloader/autoload.txt`; manage the installed `local/nanofirewall` entry from Payload Manager.

## Security consequence

If nanoFirewall fails to launch, Payload Manager can still start nanoDNS. Therefore these states are distinct:

- **DNS protected**: nanoDNS is running and its own policy is healthy.
- **nanoFirewall verified**: nanoFirewall has independently reached `VERIFIED` with an explicit assurance kind (`ROUTE_ISOLATION_V1`, `PACKET_FILTER_V1`, or `NATIVE_SELECTIVE_V1`).
- **nanoSuite strict**: both components are healthy and nanoFirewall VERIFIED; this must not be inferred from autoload completion alone.

No future nanoSuite UI/documentation may present a successful autoload sequence as proof of strict isolation.

## Coordination direction

Standalone nanoDNS must keep working without nanoFirewall. Standalone nanoFirewall must not depend on nanoDNS. The firewall-first order is therefore a deployment recommendation, not a runtime dependency.

The resident nanoFirewall candidate now publishes the versioned read-only status contract from [STATUS_CONTRACT.md](STATUS_CONTRACT.md) through `src/ps5_runtime_io.*`. Records are boot-bound, PID/freshness/sequence checked and atomically replaced; a publication failure removes the previous status so a stale VERIFIED record is not deliberately left visible. nanoDNS remains independent and does **not** consume this contract yet. The status writer/heartbeat has now been observed on the current firmware-13.60 resident run. `NATIVE_SELECTIVE_V1` identifies the validated selective native-route path; it does not assert global IPFW interception. Autoload startup itself remains outside the current console qualification.

## No automatic autoload edits

The installer/ZIP must never:
- add/remove/reorder unrelated payloads;
- enable Payload Manager autoload;
- overwrite the user's existing autoload list;
- inject an unreviewed delay;
- infer that `local/nanofirewall` or `local/nanodns` is safe merely because the slot exists.

The package is file installation only. Autoload remains an explicit user action.
