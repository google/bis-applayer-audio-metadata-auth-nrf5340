/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * PA watch: a receiver-side witness for octets of a broadcaster's periodic
 * advertising that change when they shouldn't (PAW lines in
 * docs/log_format.md). The receiver's controller drops PDUs that fail their
 * CRC, so whatever this flags went out that way. Portable C99.
 *
 * - The BASE never changes. Each report's BASE region is compared with a
 *   reference: the first BASE seen identical in 2 reports in a row.
 * - An ABISA payload stays on air for a few PA events, and copies with the same
 *   identity (AD length and type, company, version, Broadcast ID, timestamp,
 *   counter) must be identical. Either copy may be the changed one; the
 *   verifier's signature check tells which.
 * - The placeholder AD is zero-filled after its company ID.
 * - The BIGInfo fields of the controller's BIGInfo reports are fixed for a BIG.
 */
#ifndef ABISA_PAWATCH_H
#define ABISA_PAWATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * SDC per-set PA buffer cap (CONFIG_BT_CTLR_ADV_DATA_LEN_MAX; fits in 1 HCI
 * command whose PA fragment limit is 252). With 37 octets of AUX_SYNC_IND
 * overhead (1 ExtHdr Len/AdvMode + 1 Flags + 35 unencrypted BIGInfo ACAD), up
 * to 218 octets fit unchained (default 136 fits); 219-251 would chain.
 */
#define ABISA_PAW_DATA_MAX  251u
#define ABISA_PAW_DIFFS_MAX 6u   /* differing octets kept per finding */
#define ABISA_PAW_LINE_MAX  256u /* fields of one PAW line, NUL included */

enum abisa_paw_kind {
	ABISA_PAW_BASE = 0, /* the BASE region differs from the reference */
	ABISA_PAW_MSD,      /* 2 copies of 1 payload (or placeholder) differ */
	ABISA_PAW_PH,       /* a placeholder octet after the company ID isn't zero */
	ABISA_PAW_SHORT,    /* the report ends inside the reference BASE region */
	ABISA_PAW_NEWREF,   /* another BASE, 3 times in a row: now the reference */
	ABISA_PAW_KINDS,
};

struct abisa_paw_diff {
	uint16_t off; /* in the PA data */
	uint8_t was;  /* BASE: the reference; placeholder: 0; MSD: the previous copy */
	uint8_t now;
};

struct abisa_paw_finding {
	enum abisa_paw_kind kind;
	uint32_t n;       /* running count of findings, NEWREF excluded */
	uint16_t n_diffs; /* differing octets; the first ABISA_PAW_DIFFS_MAX are in d */
	struct abisa_paw_diff d[ABISA_PAW_DIFFS_MAX];
	uint16_t len;     /* this report's PA data length */
	uint16_t ref_off; /* the reference BASE region: offset and length */
	uint16_t ref_len;
	int32_t counter;  /* this report's ABISA counter, or -1 */
};

/* The fields of an HCI BIGInfo report, all fixed for a BIG. */
struct abisa_paw_biginfo {
	uint8_t num_bis;
	uint8_t nse;
	uint16_t iso_interval;
	uint8_t bn;
	uint8_t pto;
	uint8_t irc;
	uint16_t max_pdu;
	uint32_t sdu_interval;
	uint16_t max_sdu;
	uint8_t phy;
	uint8_t framing;
	uint8_t encryption;
};

enum abisa_paw_bi_field {
	ABISA_PAW_BI_NUM_BIS = 0,
	ABISA_PAW_BI_NSE,
	ABISA_PAW_BI_ISO_INTERVAL,
	ABISA_PAW_BI_BN,
	ABISA_PAW_BI_PTO,
	ABISA_PAW_BI_IRC,
	ABISA_PAW_BI_MAX_PDU,
	ABISA_PAW_BI_SDU_INTERVAL,
	ABISA_PAW_BI_MAX_SDU,
	ABISA_PAW_BI_PHY,
	ABISA_PAW_BI_FRAMING,
	ABISA_PAW_BI_ENCRYPTION,
	ABISA_PAW_BI_FIELDS,
};

/* In the mask abisa_paw_biginfo() returns: the report became the new reference. */
#define ABISA_PAW_BI_NEWREF (1u << 31)

struct abisa_paw_stats {
	uint32_t reports;              /* PA reports checked */
	uint32_t biginfo;              /* BIGInfo reports checked */
	uint32_t kind[ABISA_PAW_KINDS]; /* findings by kind */
	uint32_t bigi;                 /* BIGInfo reports that differ from the reference */
	uint32_t up[8];                /* attributed changes (BASE, placeholder) by bit: 0 to 1 */
	uint32_t down[8];              /* 1 to 0 */
};

/* Internal state; use the functions below. */
struct abisa_paw_region {
	uint8_t b[ABISA_PAW_DATA_MAX];
	uint16_t off;
	uint16_t len;
	uint16_t count; /* sightings in a row */
	bool valid;
};

struct abisa_pawatch {
	struct abisa_paw_region base_ref;  /* the BASE AD, length and type octets included */
	struct abisa_paw_region base_cand; /* the BASE seen last (no reference yet), or another one */
	struct abisa_paw_region rest_prev; /* everything after the BASE in the previous report */
	uint16_t prev_msd_off;            /* its payload or placeholder AD (in the PA data) */
	uint8_t prev_msd_kind;            /* 0: none, 1: payload, 2: placeholder */
	struct abisa_paw_biginfo bi_ref;
	struct abisa_paw_biginfo bi_cand;
	bool bi_ref_valid;
	uint16_t bi_cand_count;
	uint32_t n;
	struct abisa_paw_stats st;
};

/* Forget the references and clear the counts. */
void abisa_paw_init(struct abisa_pawatch *w);

/* A new PA sync: forget the references, keep the counts. */
void abisa_paw_resync(struct abisa_pawatch *w);

/* Clear the counts only. */
void abisa_paw_clear_stats(struct abisa_pawatch *w);

/* Check one PA report; writes up to max findings to out and returns how many. */
size_t abisa_paw_report(struct abisa_pawatch *w, const uint8_t *data, size_t len,
		       struct abisa_paw_finding *out, size_t max);

/*
 * Check one BIGInfo report. Returns the mask of fields (1 << enum
 * abisa_paw_bi_field) that differ from the reference, 0 if none or there is no
 * reference yet, with ABISA_PAW_BI_NEWREF set when this report replaced the
 * reference. ref gets the reference it was compared with, n the running count
 * of findings (both optional).
 */
uint32_t abisa_paw_biginfo(struct abisa_pawatch *w, const struct abisa_paw_biginfo *bi,
			  struct abisa_paw_biginfo *ref, uint32_t *n);

const char *abisa_paw_kind_str(enum abisa_paw_kind k);

/* The counter of the ABISA payload in PA data, or -1 if it has none. */
int32_t abisa_paw_payload_counter(const uint8_t *data, size_t len);

/* The fields of PAW lines (after "A PAW "), no newline; size >= ABISA_PAW_LINE_MAX. */
void abisa_paw_format(char *buf, size_t size, const struct abisa_paw_finding *f);
void abisa_paw_format_biginfo(char *buf, size_t size, uint32_t mask,
			     const struct abisa_paw_biginfo *ref,
			     const struct abisa_paw_biginfo *now, uint32_t n);
void abisa_paw_format_stat(char *buf, size_t size, const struct abisa_paw_stats *st);

#ifdef __cplusplus
}
#endif

#endif /* ABISA_PAWATCH_H */
