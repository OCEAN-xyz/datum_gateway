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

// The server's protocol interface on libsv2_ffi (stratum-mining/sv2-ffi),
// so that datum_sv2.c builds unchanged on SRI's crates.
//
// This file stands in for libsv2's sv2_codec.c, sv2_crypto_sodium.c,
// sv2_frame.c, sv2_msg_common.c, sv2_msg_mining.c and sv2_noise.c, and
// goes with src/sv2_sri/sv2_noise.h in place of libsv2's sv2_noise.h.
// Everything the protocol does (Noise, framing, binary encoding, which
// message a frame holds) happens in the SRI crates; what is here only
// hands the server's records to sv2_ffi.h's, which are laid out the same.
//
// Provided: the sv2_noise_* functions a server calls, datum_sv2_keys.h,
// the string helpers of sv2_codec.h, and sv2_crypto_init/random.  Not
// provided: the frame and field codec and the per-message encoders and
// decoders of libsv2.
// The server calls none of them: it gives whole messages to
// sv2_noise_write_message() and takes them from sv2_noise_read_message(),
// which are sv2_ffi_noise_encode() and sv2_ffi_noise_try_decode() here.

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <sodium.h>
#include <sv2_ffi.h>

#include "datum_sv2_keys.h"
#include "sv2_msg_common.h"
#include "sv2_msg_mining.h"
#include "sv2_noise.h"

// The error codes are shared by value, so they pass straight through.
_Static_assert(SV2_FFI_OK == SV2_OK, "error codes");
_Static_assert(SV2_FFI_NEED_MORE == SV2_NEED_MORE, "error codes");
_Static_assert(SV2_FFI_ERR_TRUNCATED == SV2_ERR_TRUNCATED, "error codes");
_Static_assert(SV2_FFI_ERR_OVERFLOW == SV2_ERR_OVERFLOW, "error codes");
_Static_assert(SV2_FFI_ERR_INVALID == SV2_ERR_INVALID, "error codes");
_Static_assert(SV2_FFI_ERR_CRYPTO == SV2_ERR_CRYPTO, "error codes");
_Static_assert(SV2_FFI_ERR_STATE == SV2_ERR_STATE, "error codes");
_Static_assert(SV2_FFI_ERR_CERT == SV2_ERR_CERT, "error codes");
_Static_assert(SV2_FFI_ERR_UNSUPPORTED == SV2_ERR_UNSUPPORTED, "error codes");
_Static_assert(SV2_FFI_ACT1_SIZE == SV2_NOISE_ACT1_SIZE, "handshake sizes");
_Static_assert(SV2_FFI_ACT2_SIZE == SV2_NOISE_ACT2_SIZE, "handshake sizes");
// So are the message type numbers.
_Static_assert(SV2_FFI_MSG_SETUP_CONNECTION == SV2_MSG_SETUP_CONNECTION, "message types");
_Static_assert(SV2_FFI_MSG_SETUP_CONNECTION_SUCCESS == SV2_MSG_SETUP_CONNECTION_SUCCESS, "message types");
_Static_assert(SV2_FFI_MSG_SETUP_CONNECTION_ERROR == SV2_MSG_SETUP_CONNECTION_ERROR, "message types");
_Static_assert(SV2_FFI_MSG_CHANNEL_ENDPOINT_CHANGED == SV2_MSG_CHANNEL_ENDPOINT_CHANGED, "message types");
_Static_assert(SV2_FFI_MSG_RECONNECT == SV2_MSG_RECONNECT, "message types");
_Static_assert(SV2_FFI_MSG_OPEN_STANDARD_MINING_CHANNEL == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, "message types");
_Static_assert(SV2_FFI_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS == SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, "message types");
_Static_assert(SV2_FFI_MSG_OPEN_MINING_CHANNEL_ERROR == SV2_MSG_OPEN_MINING_CHANNEL_ERROR, "message types");
_Static_assert(SV2_FFI_MSG_OPEN_EXTENDED_MINING_CHANNEL == SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, "message types");
_Static_assert(SV2_FFI_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS == SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, "message types");
_Static_assert(SV2_FFI_MSG_NEW_MINING_JOB == SV2_MSG_NEW_MINING_JOB, "message types");
_Static_assert(SV2_FFI_MSG_UPDATE_CHANNEL == SV2_MSG_UPDATE_CHANNEL, "message types");
_Static_assert(SV2_FFI_MSG_UPDATE_CHANNEL_ERROR == SV2_MSG_UPDATE_CHANNEL_ERROR, "message types");
_Static_assert(SV2_FFI_MSG_CLOSE_CHANNEL == SV2_MSG_CLOSE_CHANNEL, "message types");
_Static_assert(SV2_FFI_MSG_SET_EXTRANONCE_PREFIX == SV2_MSG_SET_EXTRANONCE_PREFIX, "message types");
_Static_assert(SV2_FFI_MSG_SUBMIT_SHARES_STANDARD == SV2_MSG_SUBMIT_SHARES_STANDARD, "message types");
_Static_assert(SV2_FFI_MSG_SUBMIT_SHARES_EXTENDED == SV2_MSG_SUBMIT_SHARES_EXTENDED, "message types");
_Static_assert(SV2_FFI_MSG_SUBMIT_SHARES_SUCCESS == SV2_MSG_SUBMIT_SHARES_SUCCESS, "message types");
_Static_assert(SV2_FFI_MSG_SUBMIT_SHARES_ERROR == SV2_MSG_SUBMIT_SHARES_ERROR, "message types");
_Static_assert(SV2_FFI_MSG_NEW_EXTENDED_MINING_JOB == SV2_MSG_NEW_EXTENDED_MINING_JOB, "message types");
_Static_assert(SV2_FFI_MSG_SET_NEW_PREV_HASH_MINING == SV2_MSG_SET_NEW_PREV_HASH, "message types");
_Static_assert(SV2_FFI_MSG_SET_TARGET == SV2_MSG_SET_TARGET, "message types");
_Static_assert(SV2_FFI_MSG_SET_CUSTOM_MINING_JOB == SV2_MSG_SET_CUSTOM_MINING_JOB, "message types");
_Static_assert(SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_SUCCESS == SV2_MSG_SET_CUSTOM_MINING_JOB_SUCCESS, "message types");
_Static_assert(SV2_FFI_MSG_SET_CUSTOM_MINING_JOB_ERROR == SV2_MSG_SET_CUSTOM_MINING_JOB_ERROR, "message types");
_Static_assert(SV2_FFI_MSG_SET_GROUP_CHANNEL == SV2_MSG_SET_GROUP_CHANNEL, "message types");

/////////////////////////////////
// Crypto and codec helpers
/////////////////////////////////

// The crates bring their own primitives; libsodium, which the gateway
// links for the DATUM protocol, only gives the server its random bytes.
int sv2_crypto_init(void) {
	if (sodium_init() < 0) return SV2_ERR_CRYPTO;
	return SV2_OK;
}

void sv2_crypto_random(unsigned char *buf, size_t len) {
	randombytes_buf(buf, len);
}

bool sv2_str_copy(char *dst, size_t dst_sz, T_SV2_BYTES src) {
	if (!dst_sz) return false;
	if (src.len >= dst_sz || (src.len && memchr(src.data, 0, src.len))) {
		dst[0] = 0;
		return false;
	}
	if (src.len) memcpy(dst, src.data, src.len);
	dst[src.len] = 0;
	return true;
}

T_SV2_BYTES sv2_str(const char *s) {
	size_t n = s ? strlen(s) : 0;
	if (n > 0xFFFFFFFFu) n = 0xFFFFFFFFu;
	return sv2_bytes(s, (uint32_t)n);
}

/////////////////////////////////
// Noise
/////////////////////////////////

int sv2_noise_keygen(secp256k1_context *secp, unsigned char sk[32], unsigned char xonly[32]) {
	(void)secp;
	return sv2_ffi_authority_keypair_generate(sk, xonly);
}

int sv2_noise_pubkey(secp256k1_context *secp, const unsigned char sk[32], unsigned char xonly[32]) {
	(void)secp;
	return sv2_ffi_authority_pubkey(sk, xonly);
}

// datum_sv2_keys.h: the keys hold the authority key, from which
// libsv2_ffi signs a certificate at every handshake, so there is never
// one to renew.
int datum_sv2_keys_issue(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now) {
	(void)secp;
	(void)now;
	memset(keys, 0, sizeof(*keys));
	if (!validity_seconds) return SV2_ERR_INVALID;
	keys->cert_validity_seconds = validity_seconds;
	memcpy(keys->authority_sk, authority_sk, 32);
	return sv2_ffi_authority_pubkey(keys->authority_sk, keys->authority_pk);
}

int datum_sv2_keys_renew(T_SV2_NOISE_RESPONDER_KEYS *keys, secp256k1_context *secp, const unsigned char authority_sk[32], uint32_t validity_seconds, uint32_t now, bool *renewed) {
	(void)keys;
	(void)secp;
	(void)authority_sk;
	(void)validity_seconds;
	(void)now;
	*renewed = false;
	return SV2_OK;
}

int sv2_noise_authority_pk_to_base58(const unsigned char pk[32], char *out, size_t out_sz) {
	int r = sv2_ffi_authority_pubkey_to_base58(pk, out, out_sz);
	return r < 0 ? r : SV2_OK;
}

void sv2_noise_clear(T_SV2_NOISE *n) {
	sv2_ffi_noise_free(n->ffi);
	memset(n, 0, sizeof(*n));
	n->state = SV2_NOISE_STATE_DEAD;
}

int sv2_noise_init_responder(T_SV2_NOISE *n, secp256k1_context *secp, const T_SV2_NOISE_RESPONDER_KEYS *keys) {
	(void)secp;
	memset(n, 0, sizeof(*n));
	n->ffi = sv2_ffi_noise_responder_new(keys->authority_pk, keys->authority_sk, keys->cert_validity_seconds);
	n->state = n->ffi ? SV2_NOISE_STATE_INIT : SV2_NOISE_STATE_DEAD;
	return n->ffi ? SV2_OK : SV2_ERR_INVALID;
}

int sv2_noise_responder_act2(T_SV2_NOISE *n, const unsigned char in[SV2_NOISE_ACT1_SIZE], unsigned char out[SV2_NOISE_ACT2_SIZE], uint32_t now) {
	int r;
	if (n->state != SV2_NOISE_STATE_INIT) return SV2_ERR_STATE;
	r = sv2_ffi_noise_responder_step1(n->ffi, in, now, out);
	if (r != SV2_OK) {
		sv2_noise_clear(n);
		return r;
	}
	n->state = SV2_NOISE_STATE_TRANSPORT;
	return SV2_OK;
}

/////////////////////////////////
// Messages
/////////////////////////////////

// The records of sv2_ffi.h are the server's message structs declared field
// for field in the same order, with Sv2FfiBytes for T_SV2_BYTES, so a
// record is copied whole rather than field by field.  Three fields have
// the names the specification gave them since (target, max_target,
// ntime_start); what matters to the copy is where each field sits, which
// is checked here for every field of every record.

#define SAME_LAYOUT(C, S) _Static_assert(sizeof(C) == sizeof(S) && _Alignof(C) == _Alignof(S), #C " and " #S " are laid out differently")
#define SAME_FIELD(C, c, S, s) _Static_assert(offsetof(C, c) == offsetof(S, s) && sizeof(((C *)0)->c) == sizeof(((S *)0)->s), #C "." #c " and " #S "." #s " are laid out differently")
// a field with the same name on both sides
#define SAME(C, S, f) SAME_FIELD(C, f, S, f)

SAME_LAYOUT(T_SV2_BYTES, Sv2FfiBytes);
SAME(T_SV2_BYTES, Sv2FfiBytes, data);
SAME(T_SV2_BYTES, Sv2FfiBytes, len);

SAME_LAYOUT(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, protocol);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, min_version);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, max_version);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, flags);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, endpoint_host);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, endpoint_port);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, vendor);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, hardware_version);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, firmware);
SAME(T_SV2_MSG_SETUP_CONNECTION, Sv2FfiSetupConnection, device_id);

SAME_LAYOUT(T_SV2_MSG_SETUP_CONNECTION_SUCCESS, Sv2FfiSetupConnectionSuccess);
SAME(T_SV2_MSG_SETUP_CONNECTION_SUCCESS, Sv2FfiSetupConnectionSuccess, used_version);
SAME(T_SV2_MSG_SETUP_CONNECTION_SUCCESS, Sv2FfiSetupConnectionSuccess, flags);

SAME_LAYOUT(T_SV2_MSG_SETUP_CONNECTION_ERROR, Sv2FfiSetupConnectionError);
SAME(T_SV2_MSG_SETUP_CONNECTION_ERROR, Sv2FfiSetupConnectionError, flags);
SAME(T_SV2_MSG_SETUP_CONNECTION_ERROR, Sv2FfiSetupConnectionError, error_code);

SAME_LAYOUT(T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED, Sv2FfiChannelEndpointChanged);
SAME(T_SV2_MSG_CHANNEL_ENDPOINT_CHANGED, Sv2FfiChannelEndpointChanged, channel_id);

SAME_LAYOUT(T_SV2_MSG_RECONNECT, Sv2FfiReconnect);
SAME(T_SV2_MSG_RECONNECT, Sv2FfiReconnect, new_host);
SAME(T_SV2_MSG_RECONNECT, Sv2FfiReconnect, new_port);

SAME_LAYOUT(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, Sv2FfiOpenStandardMiningChannel);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, Sv2FfiOpenStandardMiningChannel, request_id);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, Sv2FfiOpenStandardMiningChannel, user_identity);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, Sv2FfiOpenStandardMiningChannel, nominal_hash_rate);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL, Sv2FfiOpenStandardMiningChannel, max_target);

SAME_LAYOUT(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess, request_id);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess, channel_id);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess, target);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess, extranonce_prefix);
SAME(T_SV2_MSG_OPEN_STANDARD_MINING_CHANNEL_SUCCESS, Sv2FfiOpenStandardMiningChannelSuccess, group_channel_id);

SAME_LAYOUT(T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR, Sv2FfiOpenMiningChannelError);
SAME(T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR, Sv2FfiOpenMiningChannelError, request_id);
SAME(T_SV2_MSG_OPEN_MINING_CHANNEL_ERROR, Sv2FfiOpenMiningChannelError, error_code);

SAME_LAYOUT(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel, request_id);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel, user_identity);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel, nominal_hash_rate);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel, max_target);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL, Sv2FfiOpenExtendedMiningChannel, min_extranonce_size);

SAME_LAYOUT(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, request_id);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, channel_id);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, target);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, extranonce_size);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, extranonce_prefix);
SAME(T_SV2_MSG_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS, Sv2FfiOpenExtendedMiningChannelSuccess, group_channel_id);

SAME_LAYOUT(T_SV2_MSG_NEW_MINING_JOB, Sv2FfiNewMiningJob);
SAME(T_SV2_MSG_NEW_MINING_JOB, Sv2FfiNewMiningJob, channel_id);
SAME(T_SV2_MSG_NEW_MINING_JOB, Sv2FfiNewMiningJob, job_id);
SAME_FIELD(T_SV2_MSG_NEW_MINING_JOB, has_min_ntime, Sv2FfiNewMiningJob, has_ntime_start);
SAME_FIELD(T_SV2_MSG_NEW_MINING_JOB, min_ntime, Sv2FfiNewMiningJob, ntime_start);
SAME(T_SV2_MSG_NEW_MINING_JOB, Sv2FfiNewMiningJob, version);
SAME(T_SV2_MSG_NEW_MINING_JOB, Sv2FfiNewMiningJob, merkle_root);

SAME_LAYOUT(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, channel_id);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, job_id);
SAME_FIELD(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, has_min_ntime, Sv2FfiNewExtendedMiningJob, has_ntime_start);
SAME_FIELD(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, min_ntime, Sv2FfiNewExtendedMiningJob, ntime_start);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, version);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, version_rolling_allowed);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, merkle_path_count);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, merkle_path);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, coinbase_tx_prefix);
SAME(T_SV2_MSG_NEW_EXTENDED_MINING_JOB, Sv2FfiNewExtendedMiningJob, coinbase_tx_suffix);

SAME_LAYOUT(T_SV2_MSG_SET_NEW_PREV_HASH, Sv2FfiSetNewPrevHashMining);
SAME(T_SV2_MSG_SET_NEW_PREV_HASH, Sv2FfiSetNewPrevHashMining, channel_id);
SAME(T_SV2_MSG_SET_NEW_PREV_HASH, Sv2FfiSetNewPrevHashMining, job_id);
SAME(T_SV2_MSG_SET_NEW_PREV_HASH, Sv2FfiSetNewPrevHashMining, prev_hash);
SAME_FIELD(T_SV2_MSG_SET_NEW_PREV_HASH, min_ntime, Sv2FfiSetNewPrevHashMining, ntime_start);
SAME(T_SV2_MSG_SET_NEW_PREV_HASH, Sv2FfiSetNewPrevHashMining, nbits);

SAME_LAYOUT(T_SV2_MSG_SET_TARGET, Sv2FfiSetTarget);
SAME(T_SV2_MSG_SET_TARGET, Sv2FfiSetTarget, channel_id);
SAME_FIELD(T_SV2_MSG_SET_TARGET, maximum_target, Sv2FfiSetTarget, target);

SAME_LAYOUT(T_SV2_MSG_UPDATE_CHANNEL, Sv2FfiUpdateChannel);
SAME(T_SV2_MSG_UPDATE_CHANNEL, Sv2FfiUpdateChannel, channel_id);
SAME(T_SV2_MSG_UPDATE_CHANNEL, Sv2FfiUpdateChannel, nominal_hash_rate);
SAME_FIELD(T_SV2_MSG_UPDATE_CHANNEL, maximum_target, Sv2FfiUpdateChannel, max_target);

SAME_LAYOUT(T_SV2_MSG_UPDATE_CHANNEL_ERROR, Sv2FfiUpdateChannelError);
SAME(T_SV2_MSG_UPDATE_CHANNEL_ERROR, Sv2FfiUpdateChannelError, channel_id);
SAME(T_SV2_MSG_UPDATE_CHANNEL_ERROR, Sv2FfiUpdateChannelError, error_code);

SAME_LAYOUT(T_SV2_MSG_CLOSE_CHANNEL, Sv2FfiCloseChannel);
SAME(T_SV2_MSG_CLOSE_CHANNEL, Sv2FfiCloseChannel, channel_id);
SAME(T_SV2_MSG_CLOSE_CHANNEL, Sv2FfiCloseChannel, reason_code);

SAME_LAYOUT(T_SV2_MSG_SET_EXTRANONCE_PREFIX, Sv2FfiSetExtranoncePrefix);
SAME(T_SV2_MSG_SET_EXTRANONCE_PREFIX, Sv2FfiSetExtranoncePrefix, channel_id);
SAME(T_SV2_MSG_SET_EXTRANONCE_PREFIX, Sv2FfiSetExtranoncePrefix, extranonce_prefix);

SAME_LAYOUT(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, channel_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, sequence_number);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, job_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, nonce);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, ntime);
SAME(T_SV2_MSG_SUBMIT_SHARES_STANDARD, Sv2FfiSubmitSharesStandard, version);

SAME_LAYOUT(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, channel_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, sequence_number);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, job_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, nonce);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, ntime);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, version);
SAME(T_SV2_MSG_SUBMIT_SHARES_EXTENDED, Sv2FfiSubmitSharesExtended, extranonce);

SAME_LAYOUT(T_SV2_MSG_SUBMIT_SHARES_SUCCESS, Sv2FfiSubmitSharesSuccess);
SAME(T_SV2_MSG_SUBMIT_SHARES_SUCCESS, Sv2FfiSubmitSharesSuccess, channel_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_SUCCESS, Sv2FfiSubmitSharesSuccess, last_sequence_number);
SAME(T_SV2_MSG_SUBMIT_SHARES_SUCCESS, Sv2FfiSubmitSharesSuccess, new_submits_accepted_count);
SAME(T_SV2_MSG_SUBMIT_SHARES_SUCCESS, Sv2FfiSubmitSharesSuccess, new_shares_sum);

SAME_LAYOUT(T_SV2_MSG_SUBMIT_SHARES_ERROR, Sv2FfiSubmitSharesError);
SAME(T_SV2_MSG_SUBMIT_SHARES_ERROR, Sv2FfiSubmitSharesError, channel_id);
SAME(T_SV2_MSG_SUBMIT_SHARES_ERROR, Sv2FfiSubmitSharesError, sequence_number);
SAME(T_SV2_MSG_SUBMIT_SHARES_ERROR, Sv2FfiSubmitSharesError, error_code);

SAME_LAYOUT(T_SV2_MSG_SET_GROUP_CHANNEL, Sv2FfiSetGroupChannel);
SAME(T_SV2_MSG_SET_GROUP_CHANNEL, Sv2FfiSetGroupChannel, group_channel_id);
SAME(T_SV2_MSG_SET_GROUP_CHANNEL, Sv2FfiSetGroupChannel, channel_ids_count);
SAME(T_SV2_MSG_SET_GROUP_CHANNEL, Sv2FfiSetGroupChannel, channel_ids);

// sv2_ffi.h also has records for the custom job messages, which the server
// has no use for; its union is the smaller one, and every record starts
// where the union does.
_Static_assert(sizeof(((T_SV2_MESSAGE *)0)->u) <= sizeof(Sv2FfiMessageUnion), "the server's message union does not fit in Sv2FfiMessageUnion");

// The message types sv2_ffi.h has a record for and the server does not:
// SV2_ERR_UNSUPPORTED either way, as from the C core.
static bool sv2_no_record(uint8_t msg_type) {
	return msg_type == SV2_MSG_SET_CUSTOM_MINING_JOB || msg_type == SV2_MSG_SET_CUSTOM_MINING_JOB_SUCCESS || msg_type == SV2_MSG_SET_CUSTOM_MINING_JOB_ERROR;
}

// After a call on the session failed: a panic inside the crates
// (SV2_FFI_ERR_INTERNAL) leaves it to be freed and nothing else, and a
// failure of the transport itself has ended it.  Any other error left it
// as it was.
static void sv2_noise_failed(T_SV2_NOISE *n, int r) {
	if (r == SV2_FFI_ERR_INTERNAL) {
		sv2_noise_clear(n);
	} else if (!sv2_ffi_noise_is_transport(n->ffi)) {
		n->state = SV2_NOISE_STATE_DEAD;
	}
}

int sv2_noise_write_message(T_SV2_NOISE *n, const T_SV2_MESSAGE *m, unsigned char *frame, uint32_t frame_cap, unsigned char *out, uint32_t out_cap) {
	Sv2FfiMessage s;
	int r;
	(void)frame;
	(void)frame_cap;
	if (n->state != SV2_NOISE_STATE_TRANSPORT) return SV2_ERR_STATE;
	if (sv2_no_record(m->msg_type)) return SV2_ERR_UNSUPPORTED;
	s.msg_type = m->msg_type;
	memcpy(&s.u, &m->u, sizeof(m->u));
	// a record the crates refuse, or one that does not fit in out, is
	// turned down before anything is encrypted
	r = sv2_ffi_noise_encode(n->ffi, &s, out, out_cap);
	if (r < 0) sv2_noise_failed(n, r);
	return r;
}

int sv2_noise_read_message(T_SV2_NOISE *n, const unsigned char *in, uint32_t in_len, unsigned char *frame, uint32_t frame_cap, uint32_t *consumed, T_SV2_MESSAGE *m) {
	Sv2FfiMessage s;
	uint32_t held;
	int r;
	(void)frame;
	*consumed = 0;
	if (n->state != SV2_NOISE_STATE_TRANSPORT) return SV2_ERR_STATE;
	r = sv2_ffi_noise_try_decode(n->ffi, in, in_len, consumed, &s);
	held = n->rx_held + *consumed;
	if (r < 0) {
		sv2_noise_failed(n, r);
		if (n->state != SV2_NOISE_STATE_TRANSPORT) return r;
	}
	n->rx_held = (r == SV2_FFI_NEED_MORE) ? held : 0;
	// The session keeps the bytes of a frame until the frame is whole, and
	// takes one of any length its header announces.  The caller's bound on
	// a frame is kept here instead, on what the frame has taken of the
	// stream so far.
	if (held > sv2_noise_encrypted_frame_size(frame_cap)) {
		sv2_noise_clear(n);
		return SV2_ERR_OVERFLOW;
	}
	if (r == SV2_FFI_NEED_MORE) return SV2_NEED_MORE;
	// a whole frame with no message for the caller: the session goes on
	if (r != SV2_FFI_OK) return r;
	if (sv2_no_record(s.msg_type)) return SV2_ERR_UNSUPPORTED;
	// the frame header stays with the crates; a message they decode is one
	// of the base protocol
	m->extension_type = SV2_EXTENSION_BASE;
	m->msg_type = s.msg_type;
	memcpy(&m->u, &s.u, sizeof(m->u));
	return SV2_OK;
}
