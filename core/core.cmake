# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Source lists of the portable ABISA core, for the host tests and the Zephyr apps.

set(ABISA_CORE_DIR ${CMAKE_CURRENT_LIST_DIR})
set(ABISA_CORE_INCLUDE_DIRS ${ABISA_CORE_DIR}/include)
set(ABISA_CORE_SOURCES
  ${ABISA_CORE_DIR}/src/abisa_wire.c
  ${ABISA_CORE_DIR}/src/abisa_crypto.c
  ${ABISA_CORE_DIR}/src/abisa_builder.c
  ${ABISA_CORE_DIR}/src/abisa_verifier.c
  ${ABISA_CORE_DIR}/src/abisa_track.c
  ${ABISA_CORE_DIR}/src/abisa_track2.c
)
set(ABISA_CRYPTO_OPENSSL_SOURCES ${ABISA_CORE_DIR}/crypto/abisa_crypto_openssl.c)
set(ABISA_CRYPTO_PSA_SOURCES ${ABISA_CORE_DIR}/crypto/abisa_crypto_psa.c)
set(ABISA_CRYPTO_INCLUDE_DIRS ${ABISA_CORE_DIR}/crypto)
