# Architecture: what ABISA adds to each broadcast role

What changes when ABISA is added to a standard LE Audio Broadcast Source, Broadcast Assistant, and
Broadcast Sink, and where the LC3 codec sits before and after. The baseline is the stock Zephyr
samples in nRF Connect SDK v2.9.0 (`zephyr/samples/bluetooth/`).

## Summary

| Role | App | Stock sample | Added for ABISA | LC3 codec |
| :--- | :--- | :--- | :--- | :--- |
| **Broadcaster** | `apps/broadcaster` | `bap_broadcast_source` | SDU tap, PA writer thread, per-payload PA data, saved counters | Encoder stays on the application core |
| **Broadcast Assistant** | `apps/assistant` | `bap_broadcast_assistant` | BIG sync, verifier thread, verdict-driven BASS gate | No codec needed to verify |
| **Earbud** | `apps/earbud` | `bap_broadcast_sink` | Nothing | Decoder stays on the application core |

```mermaid
flowchart TD
    TX["Broadcaster<br/>Broadcast Source"]:::changed
    BA["Broadcast Assistant<br/>ABISA verifier + BASS gate"]:::changed
    EB["Earbud<br/>Sink + Scan Delegator"]:::std

    TX -->|"BIS: LC3 SDUs"| EB
    TX ==>|"BIS: LC3 SDUs<br/>PA: BASE + ABISA AD"| BA
    BA ==>|"BASS: BIS sync off<br/>on a tamper alert"| EB

    %% Thick (==>) links, counted from 0 in source order
    linkStyle 1,2 stroke:#1E8E3E
    classDef changed fill:#FDE293,stroke:#B06000,stroke-width:2px,color:#000
    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
```

In every diagram, green blocks and thick green arrows are added for ABISA, yellow blocks change,
and gray blocks are standard LE Audio.

Portable code lives in `core/` and `logic/`. The apps bind it to Zephyr threads, queues, and
Bluetooth APIs; `sim/` binds the same code to a host simulator.

## Design rule: hash the encoded SDUs

Each ABISA hash covers 5 encoded LC3 SDUs of 1 BIS, exactly as transmitted
([protocol.md](protocol.md#21-5-frame-window-hash-aes-128-cmac)). 3 consequences shape every role:

- **Tap after the encoder and before any decoder.** LC3 is lossy, so decoded PCM never matches the
  encoder's input and can't be hashed.

- **Tap where the SDU octets are visible.** With the HCI data path (`Data_Path_ID` `0x00`) and the
  Transparent coding format (`0x03`), the Host handles every encoded SDU. Zephyr's BAP presets and
  ISO channels default to both.

- **Keep crypto off the audio path.** AES-128-CMAC and Ed25519 never run in the thread that feeds
  the Controller, or in Bluetooth RX callbacks.

## Broadcaster

### Before: stock Broadcast Source

```mermaid
flowchart TD
    subgraph APP["Application core (Host)"]
        PCM["PCM source"]:::std
        ENC["LC3 encoder (liblc3)"]:::std
        SEND["bt_bap_stream_send()"]:::std
        PAD["PA data: BASE,<br/>written once"]:::std
        PCM --> ENC --> SEND
    end
    subgraph NET["Network core (Controller)"]
        BIG["BIG: BIS PDUs"]:::std
        PA["Periodic advertising"]:::std
    end
    SEND -->|"LC3 SDUs over HCI"| BIG
    PAD -->|"HCI"| PA

    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
    style APP fill:none,stroke:#9AA0A6,stroke-width:1px
    style NET fill:none,stroke:#9AA0A6,stroke-width:1px
```

- 1 encoder thread wakes on each `sent` callback, runs `lc3_encode()`, and calls
  `bt_bap_stream_send()`.

- PA data is the BASE, written once at startup.

### After: `apps/broadcaster`

```mermaid
flowchart TD
    subgraph APP["Application core (Host)"]
        subgraph TXT["TX thread: no crypto"]
            PCM["PCM source"]:::std
            ENC["LC3 encoder (liblc3)"]:::std
            SEND["bt_bap_stream_send()"]:::std
            PCM --> ENC --> SEND
        end
        RING[("Ring of encoded SDUs:<br/>64 frames")]:::added
        subgraph WRT["PA writer thread: all crypto"]
            HASH["AES-128-CMAC<br/>per 5-frame window"]:::added
            SIGN["Build payload,<br/>sign with Ed25519"]:::added
            PAD["PA data: BASE + ABISA AD,<br/>rewritten per payload"]:::changed
            HASH ==> SIGN ==> PAD
        end
        FLASH[("Flash: timestamp<br/>and counter limits")]:::added
        ENC ==>|"copy of each SDU"| RING
        RING ==> HASH
        FLASH -.-> SIGN
    end
    subgraph NET["Network core (Controller)"]
        BIG["BIG: BIS PDUs"]:::std
        PA["Periodic advertising"]:::std
    end
    SEND -->|"LC3 SDUs over HCI"| BIG
    PAD ==>|"HCI"| PA

    %% Added links (thick ==> and dashed -.->), counted from 0 in source order
    linkStyle 2,3,4,5,6,8 stroke:#1E8E3E
    classDef added fill:#A8DAB5,stroke:#1E8E3E,stroke-width:2px,color:#000
    classDef changed fill:#FDE293,stroke:#B06000,stroke-width:2px,color:#000
    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
    style APP fill:none,stroke:#9AA0A6,stroke-width:1px
    style NET fill:none,stroke:#9AA0A6,stroke-width:1px
    style TXT fill:none,stroke:#9AA0A6,stroke-width:1px,stroke-dasharray: 4 3
    style WRT fill:none,stroke:#9AA0A6,stroke-width:1px,stroke-dasharray: 4 3
```

| Change | Where | Why |
| :--- | :--- | :--- |
| Copy each encoded SDU into a 64-frame ring | `logic/src/abisa_tx.c` | Hashing can lag without delaying audio |
| Run all crypto in a PA writer thread | `apps/broadcaster/src/pa_writer.c` | AES-128-CMAC and Ed25519 never block the TX thread |
| Rewrite PA data once per payload | `apps/broadcaster/src/pa_writer.c` | PA data is now the BASE followed by the ABISA AD |
| Count SDU completions | `logic/src/abisa_tx.c` | The `Lag` field counts frames sent after the newest hashed frame |
| Drop the partial payload at an audio gap | `logic/src/abisa_tx.c` | A 5-frame window never spans a pause |
| Save timestamp and counter limits to flash | `apps/broadcaster/src/resume.c` | Assistants treat a payload with an older timestamp as a replay |
| Provision an Ed25519 signing key | `apps/common/src/abisa_common.c` | Key management is out of scope; default builds use a public test key |

The app generates its PCM from built-in test signals. Thread priorities, payload timing, and the
flash record are in [broadcaster.md](broadcaster.md).

### LC3 encoder: did not move

The stock sample and this app both run liblc3 on the application core, right before
`bt_bap_stream_send()`. NCS's `nrf5340_audio` application encodes there too (`sw_codec_encode()` in
`src/audio/audio_system.c`). The ABISA tap copies the encoder's output, so no audio path code moves.

### PA data updates: no Controller timing needed

The Host hands PA data to the Controller in an HCI command and never writes memory that the
Controller transmits from. So it needs no PA timing to update the ABISA AD safely.

- **1 HCI command per update.** The PA writer sends LE Set Periodic Advertising Data (`0x203F`)
  with the Complete data operation (`0x03`). By default, the BASE plus ABISA AD is 136 octets.
  That stays well within the 218-octet unchained `AUX_SYNC_IND` limit (37-octet payload overhead
  with a 35-octet BIGInfo ACAD) and the 251-octet `CONFIG_BT_CTLR_ADV_DATA_LEN_MAX` buffer cap.
  Zephyr refuses multi-command updates while periodic advertising runs.

- **The Controller switches between events.** By the Core Specification (Vol 4, Part E), new data
  applies to the following PA events. An event already in progress carries the old or the new data.

- **Updates never overlap.** Once streaming, only the PA writer thread writes PA data, and each
  write returns after the Controller's Command Complete event.

- **The Host can't see which PA event first carries a payload.** It goes out up to 1 PA interval
  after the write. The `Lag` field and the verifier's search window absorb that delay
  ([verifier.md](verifier.md#placement)).

- **A broken AD fails closed.** An AD that doesn't parse or verify raises a `malformed` or
  `signature` alert, and the gate turns BIS sync off.

The only Controller timing the Host reads is the BIG anchor, for the TX slip monitor
([broadcaster.md](broadcaster.md#tx-slip-monitor)).

### PA data updates: what was measured

Measured on nRF5340 DKs running this repo's broadcaster and assistant (Nordic SoftDevice Controller,
NCS v2.9.0). Every run used a 100ms PA interval and 1 PA write per 200ms payload.

Long runs at the default 100ms minimum write spacing (1 broadcaster, 1 assistant; 1 PA write per
200ms payload):

| Check | Result |
| :--- | :--- |
| PA data integrity over 73 h | 0 changed octets in 2.6 million PA reports |
| Payload signatures over 40 h | 0 failures in 1.43 million PA reports |
| PA events missed in 28 min (quiet RF) | 0 |
| PA events missed in a 69 h run | 214 (about 0.01%) |
| PA writes in a clean 20 min run | 6,180, spaced 199–201ms apart |
| NULL BIS events in that 20 min run | 0 |
| Hashes verified in that 20 min run | 24,600 of 24,600, with 0 alerts |

The assistant's PA watch runs rows 1, 3, and 4 on every PA report (`A PAW` lines in
[log_format.md](log_format.md)). The verifier checks signatures (row 2) and window hashes (row 7),
and the broadcaster logs rows 5 and 6. Because PA writes follow the 10ms ISO audio clock, each boot
above landed every write at the same offset inside the 100ms PA cycle.

Write-offset sweep (1 broadcaster with 136-octet PA data, 2 assistants; 46 min at
`abisa spacing 201` between 10 min baselines at `spacing 100`). Spacing writes by 201ms (2 PA
intervals plus 1ms) steps each write 1ms later inside the 100ms PA cycle, marching across the
Controller's transmit cutoff. Using 2 assistants separates broadcaster drops from single-receiver
RF loss:

| Check | Result |
| :--- | :--- |
| PA writes (sweep / all 3 phases) | 13,706 / 19,730; 0 HCI errors; 0 NULL BIS events |
| Write-start offset coverage (sweep) | 80 of 100 bins (1ms each; 78–211 writes per hit bin); 373 across the 2ms Controller cutoff |
| PA data integrity across both assistants | 0 changed octets in 79,249 PA reports |
| Verification and alerts | 0 tampered hashes; 0 alerts; 105 coalesced writes matched 105 benign counter jumps |
| PA events missed by both assistants | 19 of 27,624 in sweep (0.069%); 4 of 6,024 post-baseline (0.066%); 1 of 6,024 pre-baseline (0.017%) |
| Sweep miss clustering at the cutoff | None (2 of 19 dual-assistant misses near cutoff; chi-squared 9.92, p = 0.36 across 10ms bins) |

The 20 unhit 1ms bins occur because the higher-priority LC3 encoder thread preempts the PA writer
for 2ms of every 10ms audio frame. Every missed PA event was a single-event gap, and 0 audio SDUs
were lost.

Not measured:

- **Those 20 LC3-blocked offsets.** The nearest 2 fell 2–4ms past the Controller cutoff in this
  boot, with the remaining 18 repeating every 10ms. Restarting the broadcaster starts PA and BIG at
  a new relative phase, which moves the 2ms LC3 windows to different PA offsets.

- **Other setups.** No long run covers another Controller or another PA interval.

## Broadcast Assistant

### Before: stock Broadcast Assistant

```mermaid
flowchart TD
    subgraph NET["Network core (Controller)"]
        PAS["PA sync"]:::std
    end
    subgraph APP["Application core (Host)"]
        BASE["Read the BASE"]:::std
        BASSC["BASS client:<br/>Add Source"]:::std
        BASE --> BASSC
    end
    EB(["Earbud: BASS server"]):::std
    PAS -->|"PA reports: BASE"| BASE
    BASSC -->|"ACL link"| EB

    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
    style APP fill:none,stroke:#9AA0A6,stroke-width:1px
    style NET fill:none,stroke:#9AA0A6,stroke-width:1px
```

- The stock assistant syncs to the PA only to read the BASE, then writes Add Source to the earbud.

- It never syncs to the BIG, receives no ISO data, and has no codec.

### After: `apps/assistant`

```mermaid
flowchart TD
    subgraph NET["Network core (Controller)"]
        PAS["PA sync"]:::std
        BIGS["BIG sync"]:::added
    end
    subgraph APP["Application core (Host)"]
        PAQ[("PA report queue:<br/>4 reports")]:::added
        SDUQ[("SDU queue:<br/>32 SDUs")]:::added
        subgraph VT["Verifier thread: all crypto"]
            VER["ABISA verifier<br/>CMAC, Ed25519, placement"]:::added
            GATE["Gate policy"]:::added
            VER ==>|"alerts,<br/>verified payloads"| GATE
        end
        BASSC["BASS client: Add Source,<br/>Modify Source, PAST"]:::changed
        PAQ ==> VER
        SDUQ ==> VER
        GATE ==> BASSC
    end
    EB(["Earbud: BASS server"]):::std
    PAS ==>|"PA reports:<br/>BASE + ABISA AD"| PAQ
    BIGS ==>|"LC3 SDUs over HCI"| SDUQ
    BASSC -->|"ACL link"| EB

    %% Thick (==>) links, counted from 0 in source order
    linkStyle 0,1,2,3,4,5 stroke:#1E8E3E
    classDef added fill:#A8DAB5,stroke:#1E8E3E,stroke-width:2px,color:#000
    classDef changed fill:#FDE293,stroke:#B06000,stroke-width:2px,color:#000
    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
    style APP fill:none,stroke:#9AA0A6,stroke-width:1px
    style NET fill:none,stroke:#9AA0A6,stroke-width:1px
    style VT fill:none,stroke:#9AA0A6,stroke-width:1px,stroke-dasharray: 4 3
```

| Change | Where | Why |
| :--- | :--- | :--- |
| Sync to the BIG and receive every SDU | `apps/assistant/src/sync.c` | The verifier needs each encoded SDU with its sequence number, timestamp, and status |
| Forward every PA report | `apps/assistant/src/sync.c` | Each report carries the newest ABISA AD |
| Copy SDUs and PA reports into 2 queues | `apps/assistant/src/asst_pipe.c` | Bluetooth RX callbacks never wait for crypto |
| Run the verifier in its own thread | `apps/assistant/src/asst_pipe.c` | 1 thread owns AES-128-CMAC, Ed25519, and the 512-slot history |
| Drive BASS from verifier verdicts | `logic/src/abisa_gate.c` | A tamper alert turns BIS sync off; 3 verified payloads turn it back on |
| Use a 51.25ms ACL connection interval | `apps/assistant/src/gate.c` | It drifts against the 10ms ISO interval, so collisions with the BIG never last |
| Provision trusted public keys | `apps/common/src/abisa_common.c` | Key management is out of scope; default builds trust a public test key |

The verifier's rules are in [verifier.md](verifier.md).

### LC3 decoder: none needed

The verifier hashes the received SDUs as they arrive, so the assistant decodes nothing to verify.
The optional `-DFILE_SUFFIX=usb` build adds a liblc3 decoder for listening
(`apps/assistant/src/audio_out.c`); the verifier never reads its output.

## Earbud

```mermaid
flowchart TD
    BA(["Broadcast Assistant"]):::std
    TX(["Broadcaster"]):::std
    BASS["BASS server<br/>(Scan Delegator)"]:::std
    SYNC["PA sync and BIG sync"]:::std
    DEC["LC3 decoder (liblc3)"]:::std
    OUT["Audio out"]:::std

    BA -->|"BASS: Add Source,<br/>Modify Source"| BASS
    BASS -->|"BIS_Sync 0: leave the BIG<br/>non-zero: sync to it"| SYNC
    TX -->|"BIS: LC3 SDUs"| SYNC
    SYNC -->|"LC3 SDUs over HCI"| DEC
    DEC --> OUT

    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
```

The earbud is a standard Broadcast Sink with a BASS server, and it knows nothing about ABISA
([apps/earbud/README.md](../apps/earbud/README.md)). The gate expects 2 standard BASS behaviors:

- Leave the BIG at once when Modify Source sets `BIS_Sync` to 0, and rejoin when it is non-zero.

- Keep the PA sync meanwhile, so that rejoining is quick.

### LC3 decoder: did not move

The stock sample and this app both run liblc3 on the application core, in a decode thread fed by the
ISO receive callback.

## When the LC3 codec is offloaded

Some platforms run LC3 behind HCI: the Controller transcodes (coding format LC3, `0x06`), or audio
reaches it on a vendor-specific data path (`Data_Path_ID` `0x01`–`0xFE`). The Host then never sees
the encoded SDUs, so the broadcaster tap has nothing to copy. This repo builds option 1 only.

```mermaid
flowchart TD
    PCM["Host: PCM source"]:::std
    subgraph CODEC["Controller or audio DSP: offloaded codec"]
        ENC["LC3 encoder"]:::std
        BIG["BIG: BIS PDUs"]:::std
        HASH3["Option 3:<br/>hash at the encoder"]:::added
        ENC --> BIG
        ENC ==> HASH3
    end
    subgraph HOST["Host: ABISA"]
        HASH2["Option 2:<br/>hash on the Host"]:::added
        SIGN["Build and sign payload,<br/>write PA data"]:::added
        HASH2 ==> SIGN
    end
    PCM -->|"PCM"| ENC
    ENC ==>|"copy of each<br/>encoded SDU"| HASH2
    HASH3 ==>|"4-octet hashes"| SIGN

    %% Thick (==>) links, counted from 0 in source order
    linkStyle 1,2,4,5 stroke:#1E8E3E
    classDef added fill:#A8DAB5,stroke:#1E8E3E,stroke-width:2px,color:#000
    classDef std fill:#F1F3F4,stroke:#5F6368,stroke-width:1px,color:#000
    style CODEC fill:none,stroke:#9AA0A6,stroke-width:1px
    style HOST fill:none,stroke:#9AA0A6,stroke-width:1px
```

| Option | What moves | Cost |
| :--- | :--- | :--- |
| **1. Host codec** | The LC3 encoder moves to the Host, as in this repo | Host CPU time for encoding |
| **2. SDU tap** | A copy of each encoded SDU returns to the Host | 1 more data path out of the codec |
| **3. Hash at the encoder** | The window hash moves next to the encoder | Only 4 octets per 5 frames return to the Host |

- **Signing stays on the Host in every option.** The v1 window hash uses an all-zero key (chosen
  because AES-128, the block cipher under AES-CMAC, is widely available in Bluetooth Controllers;
  see [SECURITY.md](../SECURITY.md#threat-model-and-limits)), so the codec side holds no secret.
  Replacing CMAC with a salted truncated SHA hash in the next version is transparent to the
  underlying Bluetooth transport and architecture.

- **The assistant has the same constraint.** It must receive the BIS SDUs over the HCI data path, or
  tap them before an offloaded decoder.

- **A sink can also verify by itself.** It would feed the verifier core from a tap before its
  decoder. This repo doesn't build that.
