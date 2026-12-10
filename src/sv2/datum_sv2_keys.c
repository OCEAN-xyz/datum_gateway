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

// The C layer's responder keys (datum_sv2_keys.h), on libsv2: the gateway
// holds the authority key and issues the certificate over each thread's
// static key itself, the way a key file would be issued where the
// authority key is kept, and libsv2's responder keys hold only the static
// key and that certificate.

#include <string.h>

#include "datum_sv2_keys.h"

static int issue(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], const unsigned char authority_pk[32], const unsigned char static_sk[32], const unsigned char static_xonly[32], uint32_t validity_seconds, uint32_t now) {
	unsigned char cert[SV2_NOISE_CERT_SIZE];
	uint32_t until = (now > UINT32_MAX - validity_seconds) ? UINT32_MAX : now + validity_seconds;
	int r = sv2_noise_cert_issue(secp, authority_sk, static_xonly, now, until, cert);
	if (r == SV2_OK) r = sv2_noise_responder_keys_load(keys, secp, authority_pk, static_sk, cert, now);
	return r;
}

int datum_sv2_keys_issue(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now) {
	unsigned char authority_pk[32], static_sk[32], static_xonly[32];
	int r;

	if (!validity_seconds) return SV2_ERR_INVALID;
	r = sv2_noise_pubkey(secp, authority_sk, authority_pk);
	if (r == SV2_OK) r = sv2_noise_keygen(secp, static_sk, static_xonly);
	if (r == SV2_OK) r = issue(keys, secp, authority_sk, authority_pk, static_sk, static_xonly, validity_seconds, now);
	sv2_crypto_memzero(static_sk, sizeof(static_sk));
	return r;
}

int datum_sv2_keys_renew(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now, bool *renewed) {
	T_SV2_NOISE_RESPONDER_KEYS old;
	int r;

	*renewed = false;
	if (!validity_seconds) return SV2_ERR_INVALID;
	if (now >= keys->cert_valid_from && now - keys->cert_valid_from < validity_seconds / 2) return SV2_OK;

	// loading writes the keys, so the static key comes from a copy, and
	// the keys stay as they were if anything fails
	old = *keys;
	r = issue(keys, secp, authority_sk, old.authority_pk, old.static_sk, old.static_xonly, validity_seconds, now);
	if (r == SV2_OK) {
		*renewed = true;
	} else {
		*keys = old;
	}
	sv2_crypto_memzero(&old, sizeof(old));
	return r;
}
