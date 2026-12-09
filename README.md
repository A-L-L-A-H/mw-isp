# mw-isp (Go 1.27 ToughRADIUS Engine)

Unified ISP RADIUS, CoA, TR-069 ACS, and NOC management console built on Go 1.27 + React 19 (`@moonwitness/ui`).

## Architecture

- **RADIUS Core** (`internal/radiusd/`): UDP Auth (`:1812`, PAP & CHAP, expiry, quota, concurrency), UDP Acct (`:1813`, 64-bit Gigawords & delta quota tracking), optional RadSec TLS (`MW_ISP_RADSEC_ADDR`), RFC 5176 CoA Disconnect (`:3799`).
- **Vendor Adapters** (`internal/vendor/`): MikroTik Vendor `14988` (`Mikrotik-Rate-Limit`) + RouterOS `.rsc` provisioning generator, Cisco AVPair (`9`), Huawei (`2011`).
- **TR-069 / FTTx / Outage** (`internal/tr069/`, `internal/isp/`): CWMP Inform XML & GenieACS JSON parser on `/tr069/acs`, optical RX power thresholds, prepaid voucher batches, hysteresis outage detector with tenant-configurable templates.
- **Storage** (`internal/store/`): SQLite WAL default (`MW_ISP_DB_DSN=file:mw-isp.db`) with PostgreSQL DSN support.
- **NOC Console** (`web/`): Embedded React 19 + TypeScript + `@moonwitness/ui` (`moonwitness-compact` dark skin).

## Run

```powershell
cd web; bun install; bun run typecheck; bun run build
cd ..; go test -race ./...; go build -o ./bin/mw-isp.exe ./cmd/mw-isp
./bin/mw-isp.exe serve
```
