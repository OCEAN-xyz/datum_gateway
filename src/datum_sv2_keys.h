/*
 *
 * DATUM Gateway
 * Decentralized Alternative Templates for Universal Mining
 *
 * This file is part of OCEAN's Bitcoin mining decentralization
 * project, DATUM.
 *
 * https://ocean.xyz
 *
 * ---
 *
 * Copyright (c) 2026 Bitcoin Ocean, LLC & Vincenzo Palazzo
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#ifndef _DATUM_SV2_KEYS_H_
#define _DATUM_SV2_KEYS_H_

#include <stdbool.h>
#include <stdint.h>

#include "sv2_noise.h"

// The responder keys of a server thread, from the authority key the
// gateway holds.  Each protocol layer implements these two:
//
//   src/sv2/datum_sv2_keys.c        c: a static key per thread and a
//                                   certificate over it, issued here with
//                                   libsv2's sv2_noise_cert_issue() and
//                                   loaded with
//                                   sv2_noise_responder_keys_load(), so
//                                   the keys never hold the authority
//                                   secret
//   src/sv2_sri/sv2_backend_sri.c   sri: libsv2_ffi signs a certificate at
//                                   every handshake with the authority key
//                                   the keys hold

// New keys, with a certificate valid from now for validity_seconds.
int datum_sv2_keys_issue(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now);

// A new certificate over the same static key once half of the current
// one's validity has passed, or when the clock went back before it;
// *renewed says whether there was one.
int datum_sv2_keys_renew(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now, bool *renewed);

#endif
