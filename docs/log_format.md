# Log format

Shared line format for broadcaster (`T`), assistant (`A`; legacy `R` accepted by tools), and earbud
(`E`) across firmware and `sim/`, so the same tools parse all 3. 1 ASCII line per event — firmware
`abisa_log()` caps each full line at 199 chars (`char line[200]`), while portable `logic/`
formatters (`ABISA_RXLOG_MAX`) cap the fields portion at 168 chars:

`<uptime_ms> <T|A|E|#> <TAG> key=value ...`

Hex values omit `0x`, except HCI status/reason fields in `A SYNC` and `A GATE` (`reason=0x..`,
`err=0x..`). New fields append at the end; existing names never change. Formatters live in
`logic/src/abisa_rxlog.c`, `logic/src/abisa_tx.c`, `logic/src/abisa_gate.c`, and
`logic/src/abisa_bud.c`.

## Shared boot and self-test (`#`)

| Tag | When | Fields |
| :--- | :--- | :--- |
| `BOOT` | Boot (`apps/common/src/abisa_common.c`, `apps/earbud`) | `app`, `build`, optional test-key warning (Earbud adds `name`, `location`, `max_bis`, `addr`) |
| `KAT` | Boot crypto self-test (Broadcaster, Assistant) | `cmac=ok\|FAIL us`, `rfc8032=ok\|FAIL verify_us st`, `payload=ok\|FAIL st`, `sign=ok\|FAIL sign_us`, `psa_init=FAIL`, `extra_key=invalid`, or `no signing key configured` |

## Broadcaster

| Tag | When | Fields |
| :--- | :--- | :--- |
| `PAY` | Each PA payload write | `c` counter, `ts`, `lag` (hex), `f` 1st frame ordinal, `h` up to 8 hex hashes (comma-separated, AD order), `bid` (hex); optional `flt=<kind>`. Replay logs `f=- h=-` with original `c`, `ts`, `lag` |
| `PAYH` | > 8 hashes | `c`, `i` 1st hash index, `h` |
| `FLT` | Fault armed, applied, or ended | `kind`, `ev=arm\|apply\|end`, fault params (`c`, `f`, `w`, `n`, `ms`, `age`, `bit`, `mk`, `v`, `drop`, `at`), `why` on an early end (`clear`, `hash_off`, `no_history`), `exp=alr:<alert>\|cv:<reason>` |
| `SLIP` | Injected or monitored TX slip | `kind=late\|early`, `n`, `f`, `src=inj\|mon` |
| `NOWR` | Completed payload unwritten | `c`, `f` (range), `why=coalesced\|frozen\|replay\|skippay\|hash_off\|error` (`replay`: held back by a `replay` burst) |
| `INF` | State change | `kind=start\|streaming\|broadcast_id\|base\|hash_on\|hash_off\|placeholder\|lag_on\|lag_off\|spacing\|signal\|pa_interval\|resume\|resume_save\|resume_hash_on\|resume_gap_cut\|resume_burst\|radio\|tx_power` with details (see [broadcaster.md](broadcaster.md)) |
| `ERR` | Error | `what`, `err`, context (`tx_power_save`, `resume_*`, `slip_drain`) |
| `STAT` | Every 10 s | `frames`, `null`, `q`, `pa`, `cpu` (% over 10 s, `-1` without runtime stats), `nowr`, `ext`, `skip`, `alt`, `ovf`, `err` |
| `FRM` | Per frame (`abisa log frames on`) | `f`, `d` zlib CRC-32 per BIS, `t=h\|a\|x\|u\|s` |

## Assistant (`A`)

| Tag | When | Fields |
| :--- | :--- | :--- |
| `PAY` | Payload verdicts final | `c`, `ts`, `lag`, `s0` start slot or `-`, `d` shift, `res` result letters, totals `ok`, `tam`, `cv` |
| `PAYH` | Per payload (`abisa log hashes on`) | `c`, optional `i` (when `B·N > 6`), `pa` signed PA hashes, `rx` local audio hashes (`--------` if unhashed) |
| `ALR` | Tampering | `kind` (`altered`, `extra_frames`, `missing_frames`, `frozen_pa`, `replay`, `signature`, `broadcast_id`, `malformed`, `unplaceable`), `c`, `w`, `n` |
| `INF` | State change | `kind` (`hash_off`, `no_abisa`, `unsupported`, `locked`, `ambiguous`, `unlocked`, `slip`, `slip_anomaly`, `gap`, `counter_jump`, `stale`, `counter_back`, `lag_mismatch`, `first_ok`, `reset`, `not_configured`, `crypto_err`, `slow`, `qdrop`), `v`. `first_ok` also has `big_ms`; `slow` (> `50ms`) has `what=sdu\|pa\|tick\|gate cpu tr q`; `qdrop` has `v` (SDUs), `what=sdu`, and `pa` |
| `SYNC` | PA/BIG sync or scan health | `pa`, `big`, `bid`, `name`, `interval_ms`, `bis`, `mask`, `after_pa_ms`, `reason`, `nosync`; periodic `scan=active reports baa target nosync errors`; watchdog `scan=stalled` (`act=restart n consec quiet_ms`; `act=reboot why=controller\|no_reports [n quiet_ms]`) / `pa=create_stuck` (`err act=restart\|reboot n`); errors/timeouts `scan=error` (`err n [act=reboot why=start_err]`), `pa=create_error\|stale_create\|create_timeout` (`age_ms`), `big=error\|create_timeout` (`age_ms`) `\|encrypted unsupported`, `target=save_error`, `bt_enable=error` |
| `GATE` | BASS earbud gate acts | Per bud: `act=add\|deauth\|reauth\|adopt\|past\|contested\|yield\|retry\|removed`, `bud`, `src`, `bis`, plus `pa`, `n`, `op`, `err`, `in`, `bid`. Discovery/link: `act=found\|scan_done\|connect\|connected\|disconnected\|security\|discover\|read\|init` (`addr`, `rssi`, `found`, `bud`, `level`, `states`, `idx`, `err`, `reason`). Gate level: `act=deauth bud=- why=alert\|tamper n=<deauths> en=0\|1`, `act=reauth bud=- why=verified\|source n=<reauths> en=0\|1`, `act=enable\|disable bud=- auth=0\|1` |
| `TRC` | Raw frame/PA trace (`abisa trace on`) | `sdu bis seq ts len st`; `pa len` |
| `STAT` | Every 10 s | `ok`, `tam`, `cv`, `loss`, `slip`, `gap`, `nof`, `amb`, `unr`, `unp`, `alr`, `slips`, `gaps`, `pay`, `rep`, `first_ok_ms`, `qdrop=<sdu>/<pa>` |
| `PAW` | PA watch (`logic/src/abisa_pawatch.c`) | Octet-change findings (`kind=base\|msd\|ph\|short`, `n`, `nd`, `d=<off>:<was>><now>,…`, `c`, `len`, `rssi`), `kind=newref`, `kind=bigi\|bigi_ref`, `kind=gap ms miss c rssi` (> 1.5 PA intervals), and 60 s `kind=stat pa bi base msd ph short newref bigi up dn rssi=<min>/<mean>/<max> miss=<win>/<boot>` |

PAW offsets start at `AdvData` of `AUX_SYNC_IND` (add 39 octets for the raw PDU-header offset when
our broadcaster carries a 35-octet BIGInfo ACAD: 2-octet Link Layer PDU header plus 37-octet
payload overhead).

USB audio builds (`-DFILE_SUFFIX=usb`, `apps/assistant/src/audio_out.c`) add:

| Tag | When | Fields |
| :--- | :--- | :--- |
| `AUD` | USB, decoder, grab, or stream event | `act=init rate target_ms link_ms\|err`; `usb=connected\|configured\|streaming\|stopped\|suspended\|resumed\|reset\|disconnected`; `cfg=ok\|<reason> sr dt octets bis codec pd_us base err out samples`; `grab=armed\|captured\|sent\|abort`; `stream=on\|off` (`500ms` chunks) |
| `EAR` | Gated-left earbud model | 10 s `act=stat st stops starts l r`; `act=write bis=on\|off src=gate\|force`; state transitions `st from why d` (`ms`) |
| `AST` | Every 10 s | `usb=on\|off`, `sent`, `err=<send>/<nobuf>`, `fill_ms`, `ppm`, `und`, `skip`, `rst`, `ovf`, `disc` |
| `ADEC` | Every 10 s | `dec`, `plc`, `gap`, `reset`, `lc3err`, `badlen`, `unsup`, `qdrop` |
| `LVL` | Every `100ms` (`abisa audio meter on`) | `l`, `r` (dBFS), `ear` state |

## Earbud

Earbud (`apps/earbud`, [apps/earbud/README.md](../apps/earbud/README.md)) uses decimal for `src`
(BASS Source_ID) and hex for `bid` (Broadcast ID) and `bis` (BIS_Sync bitfield, bit 0 = BIS 1).

| Tag | When | Fields |
| :--- | :--- | :--- |
| `BOOT` (`#`) | Boot | `app=earbud`, `build`, `name`, `location`, `max_bis`, `addr` |
| `ADV` | Advertising toggle | `act=on\|off`, `err`, optional `already=1` |
| `CONN` | Assistant link | `act=connected\|disconnected\|connect\|security\|params`, `addr`, `reason` (hex), `err`, `level`, `bonded`, `interval_us`, `latency`, `timeout_ms` |
| `BASS` | Scan Delegator / receive state | `act=pa_req\|pa_term\|bis_req\|code\|state\|removed\|drop\|mod`, `src`, `bid`, `addr`, `sid`, `past`, `pa`, `enc`, `bis`, `err` |
| `BUD` | Earbud controller acts | `act` (`pa_req`, `past`, `no_past`, `scan`, `pa_synced`, `pa_lost`, `pa_retry`, `pa_fail`, `pa_off`, `pa_unwanted`, `removed`, `switch`, `bis_req`, `base`, `biginfo`, `big_sync`, `big_synced`, `big_stop`, `big_fail`, `big_lost`, `no_bis`, `need_code`, `code`), `src`, plus act fields |
| `PA` | PA sync events | `act=synced\|moved\|lost\|create_failed\|delete\|register`, `via`, `ours`, `addr`, `sid`, `interval_ms`, `reason`, `err` |
| `BIG` | BIG sync events | `act=lost\|stop`, `reason` (hex), `err` |
| `AUD` | Decoded BIS / USB / RTT audio | `act=start cfg=ok\|unsupported codec sr dt octets blocks ch samples out`; `act=stat\|stop ms sdus dec plc gap lc3err badlen unsup qdrop rms peak` (+ USB `usb fill_ms ppm und`); `act=usb_init`; `usb=...`; `stream=on\|off` (`500ms` chunks) |
| `PACS` | PACS setup error | `act=cap\|location\|supported_contexts\|available_contexts err` |
| `ERR` | Boot error | `what=bt_enable\|bud_init err` |

## Result letters (`abisa_hash_result_char()`)

Applies to Assistant `A PAY res=` verdicts:

| Letter | Result |
| :--- | :--- |
| `O` | ok |
| `X` | tamper |
| `L` | loss |
| `S` | slip |
| `G` | gap |
| `N` | no frames |
| `A` | ambiguous |
| `U` | unresolved |
| `P` | unplaced |
| `B` | BIS not synced |

Payload-level alerts (`replay`, `frozen_pa`, `signature`, `broadcast_id`, `malformed`) log `A ALR`
without an `A PAY` line. In the Dual-Scope UI ([tools/scope/README.md](../tools/scope/README.md)),
`replay`, `signature`, `broadcast_id`, and `malformed` plot as `E` (`Payload alert`) and `frozen_pa`
plots as `F` (`Frozen`).
