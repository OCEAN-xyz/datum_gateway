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

#ifndef _SV2_NOISE_H_
#define _SV2_NOISE_H_

#include <secp256k1.h>

#include "sv2_crypto.h"
#include "sv2_frame.h"
#include "sv2_msg_mining.h"

// libsv2's sv2_noise.h for the SRI layer (-DDATUM_SV2_BACKEND=sri).
//
// The functions, constants and type names are those of libsv2's sv2_noise.h
// that a server uses, so datum_sv2.c compiles against either.  The structs
// differ: the handshake and transport state live in a noise_sv2 session
// owned by libsv2_ffi (stratum-mining/sv2-ffi), and T_SV2_NOISE holds a
// handle to it.  Only what the server reads is kept in the open.
//
// Lifetime: sv2_noise_init_responder() expects a zeroed or cleared struct
// and creates the session; sv2_noise_clear() releases it.  A struct that
// was initialised must be cleared, or the session leaks.
//
// The responder keys are plain data.  noise_sv2 2.1 makes a fresh static
// key for every responder and signs a certificate valid from the handshake
// time at every handshake, so there is no static key or certificate to
// keep and datum_sv2_keys_renew() has nothing to do.  A
// responder built from a static key and a certificate issued ahead of
// time, which would take the authority secret off the gateway, comes with
// noise_sv2 3.0.0 (stratum-mining/stratum#2497).

#define SV2_NOISE_ELLSWIFT_SIZE 64
#define SV2_NOISE_ACT1_SIZE SV2_NOISE_ELLSWIFT_SIZE
#define SV2_NOISE_CERT_SIZE 74
#define SV2_NOISE_ACT2_SIZE (SV2_NOISE_ELLSWIFT_SIZE + (SV2_NOISE_ELLSWIFT_SIZE + SV2_AEAD_MAC_SIZE) + (SV2_NOISE_CERT_SIZE + SV2_AEAD_MAC_SIZE))

// Encrypted frame geometry (spec section 4)
#define SV2_NOISE_ENC_HEADER_SIZE (SV2_FRAME_HEADER_SIZE + SV2_AEAD_MAC_SIZE)
#define SV2_NOISE_MAX_CHUNK 65535
#define SV2_NOISE_MAX_PLAINTEXT_CHUNK (SV2_NOISE_MAX_CHUNK - SV2_AEAD_MAC_SIZE)

typedef struct {
	unsigned char authority_sk[32];
	unsigned char authority_pk[32]; // x-only, what miners configure
	uint32_t cert_validity_seconds;
} T_SV2_NOISE_RESPONDER_KEYS;

#define SV2_NOISE_STATE_INIT 0
#define SV2_NOISE_STATE_TRANSPORT 2
#define SV2_NOISE_STATE_DEAD 3

struct Sv2FfiNoise;

typedef struct {
	struct Sv2FfiNoise *ffi;
	int state;
	// input the session holds of a frame that is not whole yet
	uint32_t rx_held;
} T_SV2_NOISE;

// A new authority key pair, and the x-only public key of a secret key, as
// libsv2 has them.  secp is not used.  The responder keys come from
// datum_sv2_keys.h.
int sv2_noise_keygen(secp256k1_context *secp, unsigned char sk[32], unsigned char xonly[32]);
int sv2_noise_pubkey(secp256k1_context *secp, const unsigned char sk[32], unsigned char xonly[32]);

int sv2_noise_authority_pk_to_base58(const unsigned char pk[32], char *out, size_t out_sz);

int sv2_noise_init_responder(T_SV2_NOISE *n, secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys);
int sv2_noise_responder_act2(T_SV2_NOISE *n, const unsigned char in[SV2_NOISE_ACT1_SIZE], unsigned char out[SV2_NOISE_ACT2_SIZE], uint32_t now);

static inline bool sv2_noise_is_transport(const T_SV2_NOISE *n) {
	return n->state == SV2_NOISE_STATE_TRANSPORT;
}

void sv2_noise_clear(T_SV2_NOISE *n);

// Bytes on the wire for a plaintext frame of frame_len bytes (header
// included), or 0 when frame_len is smaller than a header.  This is the
// transport's geometry, the same whoever encrypts; the self-test holds it
// against what libsv2_ffi says of a message (datum_sv2_channel_tests()).
static inline uint32_t sv2_noise_encrypted_frame_size(uint32_t frame_len) {
	uint32_t payload_len;
	if (frame_len < SV2_FRAME_HEADER_SIZE) return 0;
	payload_len = frame_len - SV2_FRAME_HEADER_SIZE;
	return SV2_NOISE_ENC_HEADER_SIZE + payload_len + ((payload_len + SV2_NOISE_MAX_PLAINTEXT_CHUNK - 1) / SV2_NOISE_MAX_PLAINTEXT_CHUNK) * SV2_AEAD_MAC_SIZE;
}

// Whole messages, as in libsv2's sv2_noise.h.  The crates encode and
// encrypt in one step and keep the frame they decode, so `frame` is not
// used here: a decoded message's byte fields point into memory the session
// keeps until the next call on n.  frame_cap still bounds the plaintext
// frame the session is let to take.
int sv2_noise_write_message(T_SV2_NOISE *n, const T_SV2_MESSAGE *m, unsigned char *frame, uint32_t frame_cap, unsigned char *out, uint32_t out_cap);
int sv2_noise_read_message(T_SV2_NOISE *n, const unsigned char *in, uint32_t in_len, unsigned char *frame, uint32_t frame_cap, uint32_t *consumed, T_SV2_MESSAGE *m);

#endif
