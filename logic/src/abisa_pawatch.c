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
 * PA watch (see abisa_pawatch.h).
 */
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_pawatch.h"
#include "abisa/abisa_types.h"

#define AD_SVC_DATA16    0x16u
#define AD_MSD           0xFFu
#define UUID_BASIC_AUDIO 0x1851u
/*
 * AD length and type, company, version, Broadcast ID, timestamp, counter (2
 * octets in version 1; 1 octet and the reserved octet in version 2).
 */
#define IDENT_LEN   14u
#define PH_ZERO_OFF 4u /* the placeholder's zero fill starts after its company ID */
#define CONFIRM_REF 2u /* identical sightings in a row that make a first reference */
#define CONFIRM_NEW 3u /* ... that replace one */

enum { MSD_NONE = 0, MSD_PAYLOAD = 1, MSD_PLACEHOLDER = 2 };

struct ad_loc {
	size_t off; /* of the length octet */
	size_t len; /* the whole AD, length octet included */
};

static uint16_t get_le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | (p[1] << 8));
}

/* The first AD in data[from, len) of this type whose data starts with one of two 16-bit values. */
static bool find_ad(const uint8_t *data, size_t from, size_t len, uint8_t type, uint16_t v1,
		    uint16_t v2, struct ad_loc *out)
{
	size_t i = from;

	while (i < len) {
		size_t l = data[i];

		if (l == 0u || i + 1u + l > len) {
			return false; /* early termination, or malformed */
		}
		if (data[i + 1u] == type && l >= 3u) {
			uint16_t v = get_le16(&data[i + 2u]);

			if (v == v1 || v == v2) {
				out->off = i;
				out->len = 1u + l;
				return true;
			}
		}
		i += 1u + l;
	}
	return false;
}

static void region_set(struct abisa_paw_region *r, const uint8_t *data, size_t off, size_t len)
{
	memcpy(r->b, &data[off], len);
	r->off = (uint16_t)off;
	r->len = (uint16_t)len;
	r->count = 1;
	r->valid = true;
}

static bool region_same(const struct abisa_paw_region *r, const uint8_t *data, size_t off,
			size_t len)
{
	return r->valid && r->off == off && r->len == len && memcmp(r->b, &data[off], len) == 0;
}

static void count_bits(struct abisa_paw_stats *st, uint8_t was, uint8_t now)
{
	for (unsigned int b = 0; b < 8u; b++) {
		uint8_t m = (uint8_t)(1u << b);

		if (((was ^ now) & m) != 0u) {
			if ((now & m) != 0u) {
				st->up[b]++;
			} else {
				st->down[b]++;
			}
		}
	}
}

static void add_diff(struct abisa_paw_finding *f, size_t off, uint8_t was, uint8_t now)
{
	if (f->n_diffs < ABISA_PAW_DIFFS_MAX) {
		f->d[f->n_diffs].off = (uint16_t)off;
		f->d[f->n_diffs].was = was;
		f->d[f->n_diffs].now = now;
	}
	f->n_diffs++;
}

static struct abisa_paw_finding *new_finding(struct abisa_pawatch *w, struct abisa_paw_finding *out,
					    size_t max, size_t *n_out, enum abisa_paw_kind kind,
					    size_t len, int32_t counter)
{
	struct abisa_paw_finding *f;

	w->st.kind[kind]++;
	if (kind != ABISA_PAW_NEWREF) {
		w->n++;
	}
	if (*n_out >= max) {
		return NULL; /* counted, not reported */
	}
	f = &out[(*n_out)++];
	memset(f, 0, sizeof(*f));
	f->kind = kind;
	f->n = w->n;
	f->len = (uint16_t)len;
	f->ref_off = w->base_ref.off;
	f->ref_len = w->base_ref.len;
	f->counter = counter;
	return f;
}

void abisa_paw_resync(struct abisa_pawatch *w)
{
	struct abisa_paw_stats st = w->st;
	uint32_t n = w->n;

	memset(w, 0, sizeof(*w));
	w->st = st;
	w->n = n;
}

void abisa_paw_init(struct abisa_pawatch *w)
{
	memset(w, 0, sizeof(*w));
}

void abisa_paw_clear_stats(struct abisa_pawatch *w)
{
	memset(&w->st, 0, sizeof(w->st));
	w->n = 0;
}

/* The first BASE AD in the report, if it fits a region. */
static bool find_base(const uint8_t *data, size_t len, struct ad_loc *b)
{
	return find_ad(data, 0, len, AD_SVC_DATA16, UUID_BASIC_AUDIO, UUID_BASIC_AUDIO, b) &&
	       b->len <= ABISA_PAW_DATA_MAX;
}

/* No reference yet: a BASE identical in CONFIRM_REF reports in a row becomes it. */
static void base_learn(struct abisa_pawatch *w, const uint8_t *data, size_t len)
{
	struct ad_loc b;

	if (!find_base(data, len, &b)) {
		w->base_cand.valid = false;
		return;
	}
	if (region_same(&w->base_cand, data, b.off, b.len)) {
		w->base_cand.count++;
	} else {
		region_set(&w->base_cand, data, b.off, b.len);
	}
	if (w->base_cand.count >= CONFIRM_REF) {
		w->base_ref = w->base_cand;
		w->base_cand.valid = false;
	}
}

/* With a reference: compare the BASE region. Returns false if the report replaced the reference. */
static bool base_check(struct abisa_pawatch *w, const uint8_t *data, size_t len, int32_t counter,
		       struct abisa_paw_finding *out, size_t max, size_t *n_out)
{
	const struct abisa_paw_region *ref = &w->base_ref;
	struct abisa_paw_finding *f;
	struct ad_loc b;

	if (len < (size_t)ref->off + ref->len) {
		(void)new_finding(w, out, max, n_out, ABISA_PAW_SHORT, len, counter);
		return true;
	}
	if (memcmp(ref->b, &data[ref->off], ref->len) == 0) {
		w->base_cand.valid = false;
		return true;
	}
	f = new_finding(w, out, max, n_out, ABISA_PAW_BASE, len, counter);
	for (size_t i = 0; i < ref->len; i++) {
		uint8_t was = ref->b[i], now = data[ref->off + i];

		if (was != now) {
			count_bits(&w->st, was, now);
			if (f != NULL) {
				add_diff(f, ref->off + i, was, now);
			}
		}
	}
	/* The same other BASE CONFIRM_NEW times in a row: the broadcaster changed it. */
	if (!find_base(data, len, &b)) {
		w->base_cand.valid = false;
		return true;
	}
	if (region_same(&w->base_cand, data, b.off, b.len)) {
		w->base_cand.count++;
	} else {
		region_set(&w->base_cand, data, b.off, b.len);
	}
	if (w->base_cand.count < CONFIRM_NEW) {
		return true;
	}
	w->base_ref = w->base_cand;
	w->base_cand.valid = false;
	w->rest_prev.valid = false;
	(void)new_finding(w, out, max, n_out, ABISA_PAW_NEWREF, len, counter);
	return false;
}

/* Everything after the BASE: copies of one payload, and the placeholder's zero fill. */
static void rest_check(struct abisa_pawatch *w, const uint8_t *data, size_t len, int32_t counter,
		       const struct ad_loc *msd, int msd_kind, struct abisa_paw_finding *out,
		       size_t max, size_t *n_out)
{
	size_t rest_off = (size_t)w->base_ref.off + w->base_ref.len;
	size_t rest_len = len - rest_off;
	const struct abisa_paw_region *prev = &w->rest_prev;
	struct abisa_paw_finding *f = NULL;
	bool found = false;

	if (rest_len > ABISA_PAW_DATA_MAX) {
		w->rest_prev.valid = false;
		return;
	}
	if (msd_kind == MSD_PLACEHOLDER) {
		/* Known content: attributed changes. */
		for (size_t i = PH_ZERO_OFF; i < msd->len; i++) {
			uint8_t now = data[msd->off + i];

			if (now == 0u) {
				continue;
			}
			if (!found) {
				f = new_finding(w, out, max, n_out, ABISA_PAW_PH, len, counter);
				found = true;
			}
			count_bits(&w->st, 0u, now);
			if (f != NULL) {
				add_diff(f, msd->off + i, 0u, now);
			}
		}
	} else if (prev->valid && prev->off == rest_off && prev->len == rest_len &&
		   prev->len > 0u && w->prev_msd_kind != MSD_NONE) {
		bool same;

		if (msd_kind == MSD_PAYLOAD) {
			/* Same identity at the same place: the same payload again. */
			size_t p = (size_t)w->prev_msd_off - rest_off;

			same = w->prev_msd_kind == MSD_PAYLOAD && msd->off == w->prev_msd_off &&
			       memcmp(&data[msd->off], &prev->b[p], IDENT_LEN) == 0;
		} else {
			/* Nothing recognizable where the last report had a payload or the
			 * placeholder, at the same length: compare octet by octet. */
			same = true;
		}
		if (same && memcmp(prev->b, &data[rest_off], rest_len) != 0) {
			f = new_finding(w, out, max, n_out, ABISA_PAW_MSD, len, counter);
			found = true;
			for (size_t i = 0; i < rest_len && f != NULL; i++) {
				if (prev->b[i] != data[rest_off + i]) {
					add_diff(f, rest_off + i, prev->b[i], data[rest_off + i]);
				}
			}
		}
	}
	if (!found) {
		/* Keep the last clean copy to compare the next one with. */
		if (rest_len > 0u) {
			region_set(&w->rest_prev, data, rest_off, rest_len);
		} else {
			w->rest_prev.valid = false;
		}
		w->prev_msd_kind = (uint8_t)msd_kind;
		w->prev_msd_off = (uint16_t)(msd_kind != MSD_NONE ? msd->off : 0u);
	}
}

static bool is_zero_filled(const uint8_t *p, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (p[i] != 0u) {
			return false;
		}
	}
	return true;
}

/* A well-formed payload AD of version 1 or 2. */
static bool is_payload_msd(const uint8_t *ad, size_t len)
{
	if (len < ABISA_V1_AD_SIZE(1, 1) || !abisa_version_supported(ad[ABISA_OFF_VERSION])) {
		return false;
	}
	const uint8_t version = ad[ABISA_OFF_VERSION];
	const uint8_t b = ad[ABISA_OFF_NUM_BIS];
	const uint8_t n = ad[ABISA_OFF_NUM_HASH];

	if (version == ABISA_VERSION_2 && ad[ABISA_OFF_V2_RESERVED] != 0u) {
		return false;
	}
	return b >= 1u && n >= 1u && (unsigned int)b * n <= abisa_max_hashes(version) &&
	       len == abisa_ad_size(version, b, n);
}

/* The counter of a payload AD as sent: 16 bits in version 1, 8 in version 2. */
static int32_t msd_counter(const uint8_t *ad)
{
	return ad[ABISA_OFF_VERSION] == ABISA_VERSION_2 ? (int32_t)ad[ABISA_OFF_COUNTER]
							: (int32_t)get_le16(&ad[ABISA_OFF_COUNTER]);
}

size_t abisa_paw_report(struct abisa_pawatch *w, const uint8_t *data, size_t len,
		       struct abisa_paw_finding *out, size_t max)
{
	size_t n_out = 0;
	struct ad_loc msd = {0};
	int msd_kind = MSD_NONE;
	int32_t counter = -1;
	size_t from;

	w->st.reports++;
	if (data == NULL || len == 0u) {
		return 0;
	}
	if (!w->base_ref.valid) {
		base_learn(w, data, len);
		return 0;
	}
	from = (size_t)w->base_ref.off + w->base_ref.len;
	if (from <= len &&
	    find_ad(data, from, len, AD_MSD, ABISA_COMPANY_ID, ABISA_COMPANY_PLACEHOLDER, &msd)) {
		uint16_t company = get_le16(&data[msd.off + 2u]);

		if (company == ABISA_COMPANY_PLACEHOLDER &&
		    (ABISA_COMPANY_ID != ABISA_COMPANY_PLACEHOLDER ||
		     is_zero_filled(&data[msd.off + PH_ZERO_OFF], msd.len - PH_ZERO_OFF) ||
		     (!is_payload_msd(&data[msd.off], msd.len) &&
		      w->prev_msd_kind != MSD_PAYLOAD))) {
			msd_kind = MSD_PLACEHOLDER;
		} else if (company == ABISA_COMPANY_ID && msd.len >= IDENT_LEN &&
			   (ABISA_COMPANY_ID != ABISA_COMPANY_PLACEHOLDER ||
			    is_payload_msd(&data[msd.off], msd.len))) {
			msd_kind = MSD_PAYLOAD;
			counter = msd_counter(&data[msd.off]);
		}
	}
	if (base_check(w, data, len, counter, out, max, &n_out) &&
	    len >= (size_t)w->base_ref.off + w->base_ref.len) {
		rest_check(w, data, len, counter, &msd, msd_kind, out, max, &n_out);
	}
	return n_out;
}

static uint32_t bi_diff(const struct abisa_paw_biginfo *a, const struct abisa_paw_biginfo *b)
{
	uint32_t m = 0;

	m |= (a->num_bis != b->num_bis) ? 1u << ABISA_PAW_BI_NUM_BIS : 0u;
	m |= (a->nse != b->nse) ? 1u << ABISA_PAW_BI_NSE : 0u;
	m |= (a->iso_interval != b->iso_interval) ? 1u << ABISA_PAW_BI_ISO_INTERVAL : 0u;
	m |= (a->bn != b->bn) ? 1u << ABISA_PAW_BI_BN : 0u;
	m |= (a->pto != b->pto) ? 1u << ABISA_PAW_BI_PTO : 0u;
	m |= (a->irc != b->irc) ? 1u << ABISA_PAW_BI_IRC : 0u;
	m |= (a->max_pdu != b->max_pdu) ? 1u << ABISA_PAW_BI_MAX_PDU : 0u;
	m |= (a->sdu_interval != b->sdu_interval) ? 1u << ABISA_PAW_BI_SDU_INTERVAL : 0u;
	m |= (a->max_sdu != b->max_sdu) ? 1u << ABISA_PAW_BI_MAX_SDU : 0u;
	m |= (a->phy != b->phy) ? 1u << ABISA_PAW_BI_PHY : 0u;
	m |= (a->framing != b->framing) ? 1u << ABISA_PAW_BI_FRAMING : 0u;
	m |= (a->encryption != b->encryption) ? 1u << ABISA_PAW_BI_ENCRYPTION : 0u;
	return m;
}

uint32_t abisa_paw_biginfo(struct abisa_pawatch *w, const struct abisa_paw_biginfo *bi,
			  struct abisa_paw_biginfo *ref, uint32_t *n)
{
	uint32_t mask = 0;

	w->st.biginfo++;
	if (!w->bi_ref_valid) {
		if (w->bi_cand_count > 0u && bi_diff(&w->bi_cand, bi) == 0u) {
			w->bi_cand_count++;
		} else {
			w->bi_cand = *bi;
			w->bi_cand_count = 1;
		}
		if (w->bi_cand_count >= CONFIRM_REF) {
			w->bi_ref = w->bi_cand;
			w->bi_ref_valid = true;
			w->bi_cand_count = 0;
		}
	} else {
		mask = bi_diff(&w->bi_ref, bi);
		if (ref != NULL) {
			*ref = w->bi_ref;
		}
		if (mask == 0u) {
			w->bi_cand_count = 0;
		} else {
			w->st.bigi++;
			w->n++;
			if (w->bi_cand_count > 0u && bi_diff(&w->bi_cand, bi) == 0u) {
				w->bi_cand_count++;
			} else {
				w->bi_cand = *bi;
				w->bi_cand_count = 1;
			}
			if (w->bi_cand_count >= CONFIRM_NEW) {
				w->bi_ref = *bi;
				w->bi_cand_count = 0;
				mask |= ABISA_PAW_BI_NEWREF;
			}
		}
	}
	if (n != NULL) {
		*n = w->n;
	}
	return mask;
}

const char *abisa_paw_kind_str(enum abisa_paw_kind k)
{
	static const char *const names[] = {"base", "msd", "ph", "short", "newref"};

	return (unsigned int)k < sizeof(names) / sizeof(names[0]) ? names[k] : "?";
}

int32_t abisa_paw_payload_counter(const uint8_t *data, size_t len)
{
	struct ad_loc msd;

	if (data == NULL ||
	    !find_ad(data, 0, len, AD_MSD, ABISA_COMPANY_ID, ABISA_COMPANY_ID, &msd) ||
	    msd.len < IDENT_LEN) {
		return -1;
	}
	if (ABISA_COMPANY_ID == ABISA_COMPANY_PLACEHOLDER &&
	    is_zero_filled(&data[msd.off + PH_ZERO_OFF], msd.len - PH_ZERO_OFF)) {
		return -1;
	}
	return msd_counter(&data[msd.off]);
}

static void append(char *buf, size_t size, size_t *pos, const char *fmt, ...)
{
	va_list ap;
	int w;

	if (*pos >= size) {
		return;
	}
	va_start(ap, fmt);
	w = vsnprintf(buf + *pos, size - *pos, fmt, ap);
	va_end(ap);
	if (w < 0) {
		return;
	}
	*pos += (size_t)w;
	if (*pos >= size) {
		*pos = size; /* truncated */
	}
}

void abisa_paw_format(char *buf, size_t size, const struct abisa_paw_finding *f)
{
	size_t pos = 0;
	unsigned int shown;

	if (size == 0u) {
		return;
	}
	buf[0] = '\0';
	switch (f->kind) {
	case ABISA_PAW_SHORT:
		append(buf, size, &pos, "kind=short n=%lu len=%u ref=%u", (unsigned long)f->n,
		       (unsigned int)f->len, (unsigned int)(f->ref_off + f->ref_len));
		return;
	case ABISA_PAW_NEWREF:
		append(buf, size, &pos, "kind=newref off=%u blen=%u len=%u", (unsigned int)f->ref_off,
		       (unsigned int)f->ref_len, (unsigned int)f->len);
		return;
	default:
		break;
	}
	append(buf, size, &pos, "kind=%s n=%lu nd=%u d=", abisa_paw_kind_str(f->kind),
	       (unsigned long)f->n, (unsigned int)f->n_diffs);
	shown = f->n_diffs < ABISA_PAW_DIFFS_MAX ? f->n_diffs : ABISA_PAW_DIFFS_MAX;
	for (unsigned int i = 0; i < shown; i++) {
		append(buf, size, &pos, "%s%u:%02x>%02x", i > 0u ? "," : "",
		       (unsigned int)f->d[i].off, (unsigned int)f->d[i].was,
		       (unsigned int)f->d[i].now);
	}
	if (f->n_diffs > shown) {
		append(buf, size, &pos, ",+");
	}
	if (f->counter >= 0) {
		append(buf, size, &pos, " c=%u", (unsigned int)f->counter);
	} else {
		append(buf, size, &pos, " c=-");
	}
	append(buf, size, &pos, " len=%u", (unsigned int)f->len);
}

static uint32_t bi_field(const struct abisa_paw_biginfo *bi, unsigned int field)
{
	switch (field) {
	case ABISA_PAW_BI_NUM_BIS:
		return bi->num_bis;
	case ABISA_PAW_BI_NSE:
		return bi->nse;
	case ABISA_PAW_BI_ISO_INTERVAL:
		return bi->iso_interval;
	case ABISA_PAW_BI_BN:
		return bi->bn;
	case ABISA_PAW_BI_PTO:
		return bi->pto;
	case ABISA_PAW_BI_IRC:
		return bi->irc;
	case ABISA_PAW_BI_MAX_PDU:
		return bi->max_pdu;
	case ABISA_PAW_BI_SDU_INTERVAL:
		return bi->sdu_interval;
	case ABISA_PAW_BI_MAX_SDU:
		return bi->max_sdu;
	case ABISA_PAW_BI_PHY:
		return bi->phy;
	case ABISA_PAW_BI_FRAMING:
		return bi->framing;
	default:
		return bi->encryption;
	}
}

void abisa_paw_format_biginfo(char *buf, size_t size, uint32_t mask,
			     const struct abisa_paw_biginfo *ref,
			     const struct abisa_paw_biginfo *now, uint32_t n)
{
	static const char *const names[ABISA_PAW_BI_FIELDS] = {
		"nbis", "nse", "iso", "bn", "pto", "irc", "mpdu", "sdui", "msdu", "phy", "frm", "enc",
	};
	size_t pos = 0;
	bool first = true;

	if (size == 0u) {
		return;
	}
	buf[0] = '\0';
	append(buf, size, &pos, "kind=%s n=%lu f=",
	       (mask & ABISA_PAW_BI_NEWREF) != 0u ? "bigi_ref" : "bigi", (unsigned long)n);
	for (unsigned int i = 0; i < ABISA_PAW_BI_FIELDS; i++) {
		if ((mask & (1u << i)) == 0u) {
			continue;
		}
		append(buf, size, &pos, "%s%s:%lu>%lu", first ? "" : ",", names[i],
		       (unsigned long)bi_field(ref, i), (unsigned long)bi_field(now, i));
		first = false;
	}
}

void abisa_paw_format_stat(char *buf, size_t size, const struct abisa_paw_stats *st)
{
	size_t pos = 0;

	if (size == 0u) {
		return;
	}
	buf[0] = '\0';
	append(buf, size, &pos, "kind=stat pa=%lu bi=%lu base=%lu msd=%lu ph=%lu short=%lu",
	       (unsigned long)st->reports, (unsigned long)st->biginfo,
	       (unsigned long)st->kind[ABISA_PAW_BASE], (unsigned long)st->kind[ABISA_PAW_MSD],
	       (unsigned long)st->kind[ABISA_PAW_PH], (unsigned long)st->kind[ABISA_PAW_SHORT]);
	append(buf, size, &pos, " newref=%lu bigi=%lu up=", (unsigned long)st->kind[ABISA_PAW_NEWREF],
	       (unsigned long)st->bigi);
	for (unsigned int b = 0; b < 8u; b++) {
		append(buf, size, &pos, "%s%lu", b > 0u ? "/" : "", (unsigned long)st->up[b]);
	}
	append(buf, size, &pos, " dn=");
	for (unsigned int b = 0; b < 8u; b++) {
		append(buf, size, &pos, "%s%lu", b > 0u ? "/" : "", (unsigned long)st->down[b]);
	}
}
