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
 * A minimal test harness for the host tests.
 */
#ifndef ABISA_HARNESS_H
#define ABISA_HARNESS_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int harness_failures;
extern const char *harness_test;

void harness_run(const char *name, void (*fn)(void));
int harness_done(void);
void harness_hex(const char *hex, uint8_t *out, size_t len);

#define RUN(fn) harness_run(#fn, fn)

#define CHECK(cond)                                                                    \
	do {                                                                           \
		if (!(cond)) {                                                         \
			fprintf(stderr, "%s:%d: [%s] CHECK(%s) failed\n", __FILE__,    \
				__LINE__, harness_test, #cond);                        \
			harness_failures++;                                            \
		}                                                                      \
	} while (0)

#define CHECK_EQ(a, b)                                                                 \
	do {                                                                           \
		long long va_ = (long long)(a), vb_ = (long long)(b);                  \
		if (va_ != vb_) {                                                      \
			fprintf(stderr, "%s:%d: [%s] CHECK_EQ(%s, %s): %lld != %lld\n",  \
				__FILE__, __LINE__, harness_test, #a, #b, va_, vb_);   \
			harness_failures++;                                            \
		}                                                                      \
	} while (0)

#define CHECK_MEM(a, b, n)                                                             \
	do {                                                                           \
		if (memcmp((a), (b), (n)) != 0) {                                      \
			fprintf(stderr, "%s:%d: [%s] CHECK_MEM(%s, %s) differ\n",       \
				__FILE__, __LINE__, harness_test, #a, #b);             \
			harness_failures++;                                            \
		}                                                                      \
	} while (0)

#endif /* ABISA_HARNESS_H */
