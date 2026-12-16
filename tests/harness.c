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
 */
#include <stdlib.h>

#include "harness.h"

int harness_failures;
const char *harness_test = "";

void harness_run(const char *name, void (*fn)(void))
{
	int before = harness_failures;

	harness_test = name;
	fn();
	printf("%s %s\n", harness_failures == before ? "PASS" : "FAIL", name);
}

int harness_done(void)
{
	printf("%s: %d failure(s)\n", harness_failures ? "FAILED" : "OK", harness_failures);
	return harness_failures ? EXIT_FAILURE : EXIT_SUCCESS;
}

static int nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

void harness_hex(const char *hex, uint8_t *out, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		int hi = nibble(hex[2 * i]);
		int lo = nibble(hex[2 * i + 1]);

		if (hi < 0 || lo < 0) {
			fprintf(stderr, "bad hex in test data\n");
			abort();
		}
		out[i] = (uint8_t)((hi << 4) | lo);
	}
}
