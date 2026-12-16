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
 * The periodic advertising interval of "abisa pa": milliseconds to and from
 * Bluetooth's 1.25ms units (shared by the shell and the host tests).
 */
#include <stdio.h>

#include "abisa/abisa_tx.h"
#include "abisa_tx_int.h"

#define UNIT_X100 125u /* one unit in hundredths of a millisecond */

static uint16_t units_from_x100(uint32_t x100)
{
	return (uint16_t)((x100 + UNIT_X100 / 2u) / UNIT_X100);
}

uint16_t abisa_tx_pa_units(uint32_t ms)
{
	if (ms > ABISA_TX_PA_MAX_MS) {
		ms = ABISA_TX_PA_MAX_MS;
	}
	return units_from_x100(ms * 100u);
}

int abisa_tx_pa_parse(const char *s, uint16_t *units)
{
	uint32_t whole = 0, frac = 0, decimals = 0, x100;
	bool dot = false, digit = false;

	if (s == NULL || units == NULL) {
		return -EINVAL;
	}
	for (; *s != '\0'; s++) {
		if (*s == '.' && !dot) {
			dot = true;
			continue;
		}
		if (*s < '0' || *s > '9') {
			return -EINVAL;
		}
		digit = true;
		if (!dot) {
			whole = whole * 10u + (uint32_t)(*s - '0');
			if (whole > ABISA_TX_PA_MAX_MS) {
				return -EINVAL;
			}
		} else if (decimals < 2u) {
			frac = frac * 10u + (uint32_t)(*s - '0');
			decimals++;
		} else {
			return -EINVAL; /* finer than the 1.25ms steps can use */
		}
	}
	if (!digit) {
		return -EINVAL;
	}
	for (; decimals < 2u; decimals++) {
		frac *= 10u;
	}
	x100 = whole * 100u + frac;
	if (x100 < ABISA_TX_PA_MIN_MS * 100u || x100 > ABISA_TX_PA_MAX_MS * 100u) {
		return -EINVAL;
	}
	*units = units_from_x100(x100);
	return 0;
}

void abisa_tx_pa_format(uint16_t units, char *buf, size_t size)
{
	uint32_t x100 = (uint32_t)units * UNIT_X100;
	unsigned long whole = (unsigned long)(x100 / 100u);
	unsigned long frac = (unsigned long)(x100 % 100u);

	if (buf == NULL || size == 0u) {
		return;
	}
	if (frac == 0u) {
		snprintf(buf, size, "%lu", whole);
	} else if (frac % 10u == 0u) {
		snprintf(buf, size, "%lu.%lu", whole, frac / 10u);
	} else {
		snprintf(buf, size, "%lu.%02lu", whole, frac);
	}
}
