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
 * Fault names, defaults, range checks and the parser for the words after
 * "abisa fault" (shared by the shell and the host simulator).
 */
#include <stdio.h>
#include <string.h>

#include "abisa/abisa_tx.h"
#include "abisa_tx_int.h"

static const char *const kind_names[ABISA_TXF_KIND_COUNT] = {
	[ABISA_TXF_NONE] = "none",
	[ABISA_TXF_ALTER] = "alter",
	[ABISA_TXF_ALTER45] = "alter45",
	[ABISA_TXF_EXTRA] = "extra",
	[ABISA_TXF_SKIP] = "skip",
	[ABISA_TXF_SKIPPAY] = "skippay",
	[ABISA_TXF_SUSPEND] = "suspend",
	[ABISA_TXF_SLIP_LATE] = "slip_late",
	[ABISA_TXF_SLIP_EARLY] = "slip_early",
	[ABISA_TXF_SLIP_PAIR] = "slip_pair",
	[ABISA_TXF_FREEZE] = "freeze",
	[ABISA_TXF_REPLAY] = "replay",
	[ABISA_TXF_BADSIG] = "badsig",
	[ABISA_TXF_BCID] = "bcid",
	[ABISA_TXF_MALFORMED] = "malformed",
	[ABISA_TXF_VERSION] = "version",
	[ABISA_TXF_CLEAR] = "clear",
};

static const char *const mal_names[ABISA_TX_MAL_COUNT] = {
	[ABISA_TX_MAL_LEN_PLUS] = "len+1",
	[ABISA_TX_MAL_LEN_MINUS] = "len-1",
	[ABISA_TX_MAL_B0] = "b0",
	[ABISA_TX_MAL_N0] = "n0",
	[ABISA_TX_MAL_BN] = "bn",
	[ABISA_TX_MAL_TRUNC] = "trunc",
	[ABISA_TX_MAL_RSV] = "rsv",
};

const char *abisa_tx_fault_name(enum abisa_tx_fault_kind kind)
{
	return (unsigned int)kind < ABISA_TXF_KIND_COUNT ? kind_names[kind] : "?";
}

const char *abisa_tx_malformed_name(enum abisa_tx_malformed mal)
{
	return (unsigned int)mal < ABISA_TX_MAL_COUNT ? mal_names[mal] : "?";
}

const char *abisa_tx_fault_usage(void)
{
	return "alter [n] [win] | alter45 <sec> | extra <k> [mid] | skip <k=3..20> | "
	       "skippay <n> | freeze [sec] | replay [age] [count] | badsig [n] | bcid [n] | "
	       "malformed <len+1|len-1|b0|n0|bn|trunc|rsv> [n] | version <v> [n] | "
	       "suspend <sec> [pos] | slip late|early <1|2> [pos] | "
	       "slip pair <late|early> <ms> [1|2] | clear";
}

static int parse_u32(const char *s, uint32_t *out)
{
	uint64_t v = 0;

	if (s == NULL || *s == '\0') {
		return -1;
	}
	for (; *s != '\0'; s++) {
		if (*s < '0' || *s > '9') {
			return -1;
		}
		v = v * 10u + (uint64_t)(*s - '0');
		if (v > 0xFFFFFFFFu) {
			return -1;
		}
	}
	*out = (uint32_t)v;
	return 0;
}

/* Seconds with up to 3 decimals, e.g. "2.5", into milliseconds. */
static int parse_sec(const char *s, uint32_t *ms)
{
	uint64_t whole = 0, frac = 0;
	unsigned int digits = 0;
	bool dot = false;
	bool any_digit = false;

	if (s == NULL || *s == '\0') {
		return -1;
	}
	for (; *s != '\0'; s++) {
		if (*s == '.' && !dot) {
			dot = true;
		} else if (*s >= '0' && *s <= '9') {
			any_digit = true;
			if (!dot) {
				whole = whole * 10u + (uint64_t)(*s - '0');
				if (whole > 1000000u) {
					return -1;
				}
			} else if (digits < 3u) {
				frac = frac * 10u + (uint64_t)(*s - '0');
				digits++;
			}
		} else {
			return -1;
		}
	}
	if (!any_digit) {
		return -1;
	}
	while (digits < 3u) {
		frac *= 10u;
		digits++;
	}
	*ms = (uint32_t)(whole * 1000u + frac);
	return 0;
}

static int fail(char *err, size_t size, const char *msg, const char *arg)
{
	if (err != NULL && size > 0u) {
		snprintf(err, size, "%s%s%s", msg, arg != NULL ? ": " : "", arg != NULL ? arg : "");
	}
	return -EINVAL;
}

/* An optional unsigned argument. */
static int opt_u32(int argc, char **argv, int i, uint32_t *out, char *err, size_t size)
{
	if (i >= argc) {
		return 0;
	}
	if (parse_u32(argv[i], out) != 0) {
		return fail(err, size, "bad number", argv[i]);
	}
	return 0;
}

static int opt_pos(int argc, char **argv, int i, int32_t *pos, char *err, size_t size)
{
	uint32_t v;

	if (i >= argc) {
		return 0;
	}
	if (parse_u32(argv[i], &v) != 0 || v > 255u) {
		return fail(err, size, "bad position", argv[i]);
	}
	*pos = (int32_t)v;
	return 0;
}

int abisa_tx_fault_parse(int argc, char **argv, struct abisa_tx_fault_req *req, char *err,
			size_t err_size)
{
	const char *k;
	uint32_t v;

	memset(req, 0, sizeof(*req));
	req->window = -1;
	req->pos = -1;
	if (err != NULL && err_size > 0u) {
		err[0] = '\0';
	}
	if (argc < 1) {
		return fail(err, err_size, "missing fault", NULL);
	}
	k = argv[0];
	if (strcmp(k, "alter") == 0) {
		req->kind = ABISA_TXF_ALTER;
		if (opt_u32(argc, argv, 1, &req->n, err, err_size) != 0) {
			return -EINVAL;
		}
		if (argc > 2) {
			if (parse_u32(argv[2], &v) != 0 || v > 255u) {
				return fail(err, err_size, "bad window", argv[2]);
			}
			req->window = (int32_t)v;
		}
		return argc > 3 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "alter45") == 0 || strcmp(k, "freeze") == 0) {
		req->kind = k[0] == 'a' ? ABISA_TXF_ALTER45 : ABISA_TXF_FREEZE;
		if (argc < 2 && req->kind == ABISA_TXF_ALTER45) {
			return fail(err, err_size, "usage: alter45 <sec>", NULL);
		}
		if (argc > 1 && parse_sec(argv[1], &req->ms) != 0) {
			return fail(err, err_size, "bad seconds", argv[1]);
		}
		return argc > 2 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "extra") == 0) {
		req->kind = ABISA_TXF_EXTRA;
		if (argc < 2 || parse_u32(argv[1], &req->n) != 0) {
			return fail(err, err_size, "usage: extra <k> [mid]", NULL);
		}
		if (argc > 2) {
			if (strcmp(argv[2], "mid") != 0) {
				return fail(err, err_size, "expected mid", argv[2]);
			}
			req->mid = true;
		}
		return argc > 3 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "skip") == 0 || strcmp(k, "skippay") == 0) {
		req->kind = k[4] == '\0' ? ABISA_TXF_SKIP : ABISA_TXF_SKIPPAY;
		if (argc < 2 || parse_u32(argv[1], &req->n) != 0) {
			return fail(err, err_size, "usage: skip <k> | skippay <n>", NULL);
		}
		return argc > 2 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "replay") == 0) {
		req->kind = ABISA_TXF_REPLAY;
		if (argc > 3) {
			return fail(err, err_size, "too many arguments", NULL);
		}
		if (argc > 1 && (parse_u32(argv[1], &req->age) != 0 || req->age == 0u ||
				 req->age >= ABISA_TX_HIST)) {
			return fail(err, err_size, "bad age (1..31)", argv[1]);
		}
		if (argc > 2 && (parse_u32(argv[2], &req->count) != 0 || req->count == 0u ||
				 req->count > ABISA_TX_MAX_REPLAY)) {
			return fail(err, err_size, "bad count (1..25)", argv[2]);
		}
		if (req->count > (req->age != 0u ? req->age : 10u)) {
			return fail(err, err_size, "count can't exceed age", argv[2]);
		}
		return 0;
	}
	if (strcmp(k, "badsig") == 0 || strcmp(k, "bcid") == 0) {
		req->kind = k[1] == 'a' ? ABISA_TXF_BADSIG : ABISA_TXF_BCID;
		if (opt_u32(argc, argv, 1, &req->n, err, err_size) != 0) {
			return -EINVAL;
		}
		return argc > 2 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "malformed") == 0) {
		req->kind = ABISA_TXF_MALFORMED;
		if (argc < 2) {
			return fail(err, err_size,
				    "usage: malformed <len+1|len-1|b0|n0|bn|trunc|rsv> [n]", NULL);
		}
		req->mal = ABISA_TX_MAL_COUNT;
		for (unsigned int i = 0; i < ABISA_TX_MAL_COUNT; i++) {
			if (strcmp(argv[1], mal_names[i]) == 0) {
				req->mal = (enum abisa_tx_malformed)i;
			}
		}
		if (req->mal == ABISA_TX_MAL_COUNT) {
			return fail(err, err_size, "unknown kind", argv[1]);
		}
		if (opt_u32(argc, argv, 2, &req->n, err, err_size) != 0) {
			return -EINVAL;
		}
		return argc > 3 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "version") == 0) {
		req->kind = ABISA_TXF_VERSION;
		if (argc < 2 || parse_u32(argv[1], &v) != 0 || v > 255u) {
			return fail(err, err_size, "usage: version <v> [n]", NULL);
		}
		req->version = (uint8_t)v;
		if (opt_u32(argc, argv, 2, &req->n, err, err_size) != 0) {
			return -EINVAL;
		}
		return argc > 3 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "suspend") == 0) {
		req->kind = ABISA_TXF_SUSPEND;
		if (argc < 2 || parse_sec(argv[1], &req->ms) != 0) {
			return fail(err, err_size, "usage: suspend <sec> [pos]", NULL);
		}
		if (opt_pos(argc, argv, 2, &req->pos, err, err_size) != 0) {
			return -EINVAL;
		}
		return argc > 3 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "slip") == 0) {
		if (argc < 3) {
			return fail(err, err_size,
				    "usage: slip late|early <1|2> [pos] | slip pair <late|early> <ms> [1|2]",
				    NULL);
		}
		if (strcmp(argv[1], "pair") == 0) {
			req->kind = ABISA_TXF_SLIP_PAIR;
			if (strcmp(argv[2], "early") == 0) {
				req->early = true;
			} else if (strcmp(argv[2], "late") != 0) {
				return fail(err, err_size, "expected late or early", argv[2]);
			}
			if (argc < 4 || parse_u32(argv[3], &req->ms) != 0) {
				return fail(err, err_size, "usage: slip pair <late|early> <ms> [1|2]",
					    NULL);
			}
			if (opt_u32(argc, argv, 4, &req->n, err, err_size) != 0) {
				return -EINVAL;
			}
			return argc > 5 ? fail(err, err_size, "too many arguments", NULL) : 0;
		}
		if (strcmp(argv[1], "late") == 0) {
			req->kind = ABISA_TXF_SLIP_LATE;
		} else if (strcmp(argv[1], "early") == 0) {
			req->kind = ABISA_TXF_SLIP_EARLY;
		} else {
			return fail(err, err_size, "expected late, early or pair", argv[1]);
		}
		if (parse_u32(argv[2], &req->n) != 0) {
			return fail(err, err_size, "bad count", argv[2]);
		}
		if (opt_pos(argc, argv, 3, &req->pos, err, err_size) != 0) {
			return -EINVAL;
		}
		return argc > 4 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	if (strcmp(k, "clear") == 0) {
		req->kind = ABISA_TXF_CLEAR;
		return argc > 1 ? fail(err, err_size, "too many arguments", NULL) : 0;
	}
	return fail(err, err_size, "unknown fault", k);
}

static uint32_t def(uint32_t v, uint32_t d)
{
	return v != 0u ? v : d;
}

int abisa_tx_fault_check(struct abisa_tx_fault_req *r, uint8_t version, uint8_t num_bis,
			 uint8_t hashes_per_bis)
{
	uint32_t fpp = abisa_frames_per_window(version) * (uint32_t)hashes_per_bis;
	bool pos_ok = r->pos < 0 || (uint32_t)r->pos < fpp;

	(void)num_bis;
	switch (r->kind) {
	case ABISA_TXF_ALTER:
		r->n = def(r->n, 1);
		return r->n <= 10000u &&
				       (r->window < 0 || (uint32_t)r->window < hashes_per_bis)
			       ? 0
			       : -EINVAL;
	case ABISA_TXF_ALTER45:
		r->ms = def(r->ms, 3000);
		return r->ms <= ABISA_TX_MAX_DURATION_MS ? 0 : -EINVAL;
	case ABISA_TXF_EXTRA:
		r->n = def(r->n, 1);
		return r->n <= 100u ? 0 : -EINVAL;
	case ABISA_TXF_SKIP:
		r->n = def(r->n, 3);
		return r->n >= 3u && r->n <= ABISA_TX_MAX_SKIP ? 0 : -EINVAL;
	case ABISA_TXF_SKIPPAY:
		r->n = def(r->n, 1);
		return r->n <= 10u ? 0 : -EINVAL;
	case ABISA_TXF_SUSPEND:
		r->ms = def(r->ms, 2000);
		return r->ms <= ABISA_TX_MAX_DURATION_MS && pos_ok ? 0 : -EINVAL;
	case ABISA_TXF_SLIP_LATE:
	case ABISA_TXF_SLIP_EARLY:
		r->n = def(r->n, 1);
		return r->n <= 2u && pos_ok ? 0 : -EINVAL;
	case ABISA_TXF_SLIP_PAIR:
		r->n = def(r->n, 1);
		r->ms = def(r->ms, 400);
		r->pos = -1;
		return r->n <= 2u && r->ms >= 200u && r->ms <= ABISA_TX_MAX_DURATION_MS ? 0 : -EINVAL;
	case ABISA_TXF_FREEZE:
		r->ms = def(r->ms, 3000);
		return r->ms <= ABISA_TX_MAX_DURATION_MS ? 0 : -EINVAL;
	case ABISA_TXF_REPLAY:
		r->age = def(r->age, 10);
		r->count = def(r->count, 1);
		return r->age < ABISA_TX_HIST && r->count <= ABISA_TX_MAX_REPLAY && r->count <= r->age
			       ? 0
			       : -EINVAL;
	case ABISA_TXF_BADSIG:
	case ABISA_TXF_BCID:
		r->n = def(r->n, 1);
		return r->n <= 10000u ? 0 : -EINVAL;
	case ABISA_TXF_MALFORMED:
		r->n = def(r->n, 1);
		/* The reserved octet exists in version 2 only. */
		return r->n <= 10000u && (unsigned int)r->mal < ABISA_TX_MAL_COUNT &&
				       (r->mal != ABISA_TX_MAL_RSV || version == ABISA_VERSION_2)
			       ? 0
			       : -EINVAL;
	case ABISA_TXF_VERSION:
		r->n = def(r->n, 1);
		/* A version no parser accepts: neither 1 nor 2. */
		return r->n <= 10000u && !abisa_version_supported(r->version) ? 0 : -EINVAL;
	case ABISA_TXF_CLEAR:
		return 0;
	default:
		return -EINVAL;
	}
}
