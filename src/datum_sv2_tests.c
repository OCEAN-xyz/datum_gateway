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

#include <string.h>

#include "datum_api.h"
#include "datum_conf.h"
#include "datum_sockets.h"
#include "datum_stratum.h"
#include "datum_coinbaser.h"
#include "datum_sv2.h"
#include "datum_sv2_channel.h"
#include "datum_utils.h"

void datum_sv2_tests(void) {
	unsigned int gidx, cbidx, flags;
	unsigned char target[32], check[32];
	uint32_t id;
	
	// job ids round trip and reject anything that was never handed out
	id = datum_sv2_job_id_pack(200, 3, DATUM_SV2_JOB_FLAG_QUICKDIFF);
	datum_test(id == (200u | (3u << 8) | (1u << 16)));
	datum_test(datum_sv2_job_id_unpack(id, &gidx, &cbidx, &flags));
	datum_test(gidx == 200 && cbidx == 3 && flags == DATUM_SV2_JOB_FLAG_QUICKDIFF);
	datum_test(datum_sv2_job_id_unpack(datum_sv2_job_id_pack(7, 255, DATUM_SV2_JOB_FLAG_EMPTY), &gidx, &cbidx, &flags));
	datum_test(!datum_sv2_job_id_unpack(datum_sv2_job_id_pack(7, 0, DATUM_SV2_JOB_FLAG_EMPTY), &gidx, &cbidx, &flags));
	datum_test(!datum_sv2_job_id_unpack(datum_sv2_job_id_pack(7, MAX_COINBASE_TYPES, 0), &gidx, &cbidx, &flags));
	datum_test(!datum_sv2_job_id_unpack(datum_sv2_job_id_pack(7, 0, 4), &gidx, &cbidx, &flags));
	datum_test(!datum_sv2_job_id_unpack(0x01000000u, &gidx, &cbidx, &flags));
	datum_test(datum_sv2_job_id_unpack(0, &gidx, &cbidx, &flags) && gidx == 0 && cbidx == 0 && flags == 0);
	
	// session ids never collide with the V1 construction for the same slot
	datum_test(datum_sv2_session_id(0, 0, 0) != (0u ^ 0xB10CF00Du));
	datum_test(datum_sv2_session_id(3, 17, 0) != datum_sv2_session_id(3, 18, 0));
	datum_test(datum_sv2_session_id(3, 17, 0) != datum_sv2_session_id(4, 17, 0));
	datum_test(((datum_sv2_session_id(5, 9, 0) ^ 0xB10CF00Du) >> 22) == 5u + 512u);
	
	// a connection's first channel keeps the id a one-channel client had,
	// V1's construction with the thread offset: client slot in the low bits
	datum_test(datum_sv2_session_id(2, 4095, 0) == ((4095u | ((2u + 512u) << 22)) ^ 0xB10CF00Du));
	
	// every channel slot of every client slot gets its own id, and none is
	// an id V1 hands out (its threads are below MAX_THREADS, its client
	// slots below MAX_CLIENTS_THREAD)
	{
		static const int cids[] = { 0, 1, 7, 4095 };
		static const int slots[] = { 0, 1, 2, 63, 64, 1023 };
		uint32_t ids[2 * 4 * 6];
		int n = 0, t, ci, si, a, b;
		for (t = 0; t < 2; t++) {
			for (ci = 0; ci < 4; ci++) {
				for (si = 0; si < 6; si++) {
					uint32_t raw;
					ids[n] = datum_sv2_session_id(t * (MAX_THREADS - 1), cids[ci], slots[si]);
					raw = ids[n] ^ 0xB10CF00Du;
					datum_test((raw & 0xFFFu) == (uint32_t)cids[ci]);
					datum_test(((raw >> 12) & 0x3FFu) == (uint32_t)slots[si]);
					datum_test((raw >> 22) >= 512u);
					n++;
				}
			}
		}
		for (a = 0; a < n; a++) {
			for (b = a + 1; b < n; b++) datum_test(ids[a] != ids[b]);
		}
	}
	
	// max_target to difficulty: all ones means no floor, the difficulty 1
	// target means 1, and each halving of the target doubles it
	memset(target, 0xFF, 32);
	datum_test(datum_sv2_diff_from_max_target(target) == 0);
	get_target_from_diff(target, 1);
	datum_test(datum_sv2_diff_from_max_target(target) == 1);
	get_target_from_diff(target, 1024);
	datum_test(datum_sv2_diff_from_max_target(target) == 1024);
	get_target_from_diff(target, 3000);
	datum_test(datum_sv2_diff_from_max_target(target) == 4096);
	get_target_from_diff(target, 4096);
	datum_test(datum_sv2_diff_from_max_target(target) == 4096);
	// between two power-of-two targets the difficulty rounds up: the
	// target handed out is never above max_target
	memset(target, 0, 32);
	memset(target, 0x55, 28);
	datum_test(datum_sv2_diff_from_max_target(target) == 4);
	get_target_from_diff(check, 4);
	datum_test(compare_hashes(check, target) <= 0);
	get_target_from_diff(target, 1);
	target[26] = 0xFE;
	datum_test(datum_sv2_diff_from_max_target(target) == 2);
	// zero cannot be met
	memset(target, 0, 32);
	datum_test(datum_sv2_diff_from_max_target(target) == DATUM_SV2_DIFF_UNREACHABLE);
	
	// a username is a payout address with stratum_v2.require_address_usernames:
	// the address before any .worker or ~modifier, on the pool address's
	// network
	{
		static const char main_pool[] = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
		static const char test_pool[] = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
		datum_test(datum_sv2_username_is_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", main_pool));
		datum_test(datum_sv2_username_is_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1", main_pool));
		datum_test(datum_sv2_username_is_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4~mod", main_pool));
		datum_test(datum_sv2_username_is_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2.rig1", main_pool));
		datum_test(datum_sv2_username_is_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", main_pool));
		datum_test(datum_sv2_username_is_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx.rig1", test_pool));
		// another network, a bad checksum, not an address, no address
		datum_test(!datum_sv2_username_is_address("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", main_pool));
		datum_test(!datum_sv2_username_is_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", test_pool));
		datum_test(!datum_sv2_username_is_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", main_pool));
		datum_test(!datum_sv2_username_is_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3", main_pool));
		datum_test(!datum_sv2_username_is_address("bitaxe1", main_pool));
		datum_test(!datum_sv2_username_is_address(".rig1", main_pool));
		datum_test(!datum_sv2_username_is_address("", main_pool));
	}
	
	// no SV2 miner gets coinbase type 2, whose extranonce sits in an
	// OP_RETURN output: not with fingerprinting off, not for a vendor the
	// fingerprinting doesn't know, and not for a Bitaxe
	{
		static T_DATUM_MINER_DATA fm;
		const bool fingerprint = datum_config.stratum_v1_fingerprint_miners;
		
		datum_config.stratum_v1_fingerprint_miners = false;
		datum_sv2_fingerprint(&fm, "Braiins", "2026-10-19 26.10-plus");
		datum_test(fm.coinbase_selection == 1);
		datum_sv2_fingerprint(&fm, "Antminer S21/Thu May 30 2024", "");
		datum_test(fm.coinbase_selection == 1);
		datum_config.stratum_v1_fingerprint_miners = true;
		datum_sv2_fingerprint(&fm, "Braiins", "2026-10-19 26.10-plus");
		datum_test(fm.coinbase_selection == 1);
		datum_sv2_fingerprint(&fm, "", "");
		datum_test(fm.coinbase_selection == 1);
		datum_sv2_fingerprint(&fm, "bitaxe", "");
		datum_test(fm.coinbase_selection == 1);
		// a type the fingerprinting picks, with the extranonce in the
		// scriptSig, is kept
		datum_sv2_fingerprint(&fm, "Antminer S21/Thu May 30 2024", "");
		datum_test(fm.coinbase_selection == 5);
		datum_config.stratum_v1_fingerprint_miners = fingerprint;
	}
	
	// with the SV2 server on, the coinbase input leaves room for the
	// extranonce push even with the longest tags, whether or not a prime id
	// lengthens the unique id push; the primary tag stays whole
	{
		static const uint32_t prime_ids[] = { 0, 0x12345678 };
		char cb[512];
		char primary[sizeof(datum_config.mining_coinbase_tag_primary)];
		char secondary[sizeof(datum_config.mining_coinbase_tag_secondary)];
		const int port = datum_config.stratum_v2_listen_port;
		const uint32_t prime_id = datum_config.prime_id;
		int n, p, on, off;
		bool whole;
		
		memcpy(primary, datum_config.mining_coinbase_tag_primary, sizeof(primary));
		memcpy(secondary, datum_config.mining_coinbase_tag_secondary, sizeof(secondary));
		memset(datum_config.mining_coinbase_tag_primary, 'P', 60);
		datum_config.mining_coinbase_tag_primary[60] = 0;
		memset(datum_config.mining_coinbase_tag_secondary, 'S', 28);
		datum_config.mining_coinbase_tag_secondary[28] = 0;
		for (p = 0; p < 2; p++) {
			datum_config.prime_id = prime_ids[p];
			datum_config.stratum_v2_listen_port = 0;
			off = generate_coinbase_input(927000, cb, NULL, NULL);
			datum_config.stratum_v2_listen_port = 23335;
			on = generate_coinbase_input(927000, cb, NULL, NULL);
			datum_test(off > 85);
			datum_test(on <= 85);
			// the height push is 4 bytes and the tag push opcode 1
			whole = true;
			for (n = 0; n < 60; n++) {
				if (cb[10 + 2 * n] != '5' || cb[11 + 2 * n] != '0') whole = false;
			}
			datum_test(whole);
		}
		// tags that fit are left alone
		strcpy(datum_config.mining_coinbase_tag_primary, "DATUM Gateway");
		strcpy(datum_config.mining_coinbase_tag_secondary, "DATUM User");
		datum_config.stratum_v2_listen_port = 0;
		off = generate_coinbase_input(927000, cb, NULL, NULL);
		datum_config.stratum_v2_listen_port = 23335;
		on = generate_coinbase_input(927000, cb, NULL, NULL);
		datum_test(on == off);
		memcpy(datum_config.mining_coinbase_tag_primary, primary, sizeof(primary));
		memcpy(datum_config.mining_coinbase_tag_secondary, secondary, sizeof(secondary));
		datum_config.stratum_v2_listen_port = port;
		datum_config.prime_id = prime_id;
	}
	
#ifdef ENABLE_API
	// The dashboard's Clients and Threads pages list a row per miner record
	// a client slot has: one for a V1 client, one per open SV2 channel, and
	// the connection's own record, not subscribed, for an SV2 connection
	// with no channel open.
	{
		static T_DATUM_SOCKET_APP v1_app, v2_app;
		static T_DATUM_CLIENT_DATA v1_slot, v2_slot;
		static T_DATUM_MINER_DATA v1_miner;
		static T_DATUM_SV2_CLIENT cl;
		static T_DATUM_SV2_CHANNEL second;
		T_DATUM_SV2_CHANNEL *table[4] = { NULL, NULL, NULL, NULL };
		T_DATUM_SOCKET_APP * const saved_app = global_sv2_app;
		T_DATUM_MINER_DATA *m;
		int pos;
		
		global_sv2_app = &v2_app;
		v1_slot.app_client_data = &v1_miner;
		pos = 0;
		datum_test(datum_api_next_miner(&v1_app, &v1_slot, &pos) == &v1_miner);
		datum_test(datum_api_next_miner(&v1_app, &v1_slot, &pos) == NULL);
		
		cl.channels = table;
		v2_slot.app_client_data = &cl;
		pos = 0;
		m = datum_api_next_miner(&v2_app, &v2_slot, &pos);
		datum_test(m == &cl.first.m && !m->subscribed);
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == NULL);
		
		// a proxy's channels in slots 0 and 2; the one in slot 1 closed
		table[0] = &cl.first;
		cl.first.m.subscribed = true;
		table[2] = &second;
		second.m.subscribed = true;
		cl.slots_used = 3;
		pos = 0;
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == &cl.first.m);
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == &second.m);
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == NULL);
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == NULL);
		
		// every channel closed again: one row for the connection
		table[0] = NULL;
		table[2] = NULL;
		cl.first.m.subscribed = false;
		second.m.subscribed = false;
		pos = 0;
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == &cl.first.m);
		datum_test(datum_api_next_miner(&v2_app, &v2_slot, &pos) == NULL);
		
		global_sv2_app = saved_app;
	}
	
	// The Status page's endpoint URIs: the host is escaped, an IPv6 literal
	// gets brackets, and a Host header whose escaped form fills the host
	// buffer still ends in it (an ASan build catches the over-read).
	{
		static T_DATUM_API_DASH_VARS vars;
		static T_DATUM_SOCKET_APP v2_app;
		T_DATUM_SOCKET_APP * const saved_app = global_sv2_app;
		char v1_addr[sizeof(datum_config.stratum_v1_listen_addr)];
		char v2_addr[sizeof(datum_config.stratum_v2_listen_addr)];
		const int v1_port = datum_config.stratum_v1_listen_port;
		const int v2_port = datum_config.stratum_v2_listen_port;
		char buf[256];
		
		memcpy(v1_addr, datum_config.stratum_v1_listen_addr, sizeof(v1_addr));
		memcpy(v2_addr, datum_config.stratum_v2_listen_addr, sizeof(v2_addr));
		datum_config.stratum_v1_listen_port = 23334;
		datum_config.stratum_v2_listen_port = 23335;
		global_sv2_app = &v2_app;
		
		// listening on every address: the host the browser asked for
		datum_config.stratum_v1_listen_addr[0] = 0;
		strcpy(vars.request_host, "gw.lan");
		datum_api_var_STRATUM_V1_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strcmp(buf, "stratum+tcp://gw.lan:23334"));
		strcpy(vars.request_host, "[fd00::5]");
		datum_api_var_STRATUM_V1_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strcmp(buf, "stratum+tcp://[fd00::5]:23334"));
		strcpy(vars.request_host, "<img src=x onerror=alert(1)>");
		datum_api_var_STRATUM_V1_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strcmp(buf, "stratum+tcp://&lt;img src=x onerror=alert(1)&gt;:23334"));
		// 251 characters and an '&' escape to exactly 256 bytes
		memset(vars.request_host, 'a', 251);
		strcpy(&vars.request_host[251], "&");
		datum_api_var_STRATUM_V1_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(strlen(buf) < sizeof(buf) && !strncmp(buf, "stratum+tcp://aaaa", 18));
		
		// a configured IPv6 address
		strcpy(datum_config.stratum_v1_listen_addr, "::1");
		datum_api_var_STRATUM_V1_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strcmp(buf, "stratum+tcp://[::1]:23334"));
		strcpy(datum_config.stratum_v2_listen_addr, "fd00::5");
		datum_api_var_STRATUM_V2_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strncmp(buf, "stratum2+tcp://[fd00::5]:23335", 30) && (!buf[30] || buf[30] == '/'));
		strcpy(datum_config.stratum_v2_listen_addr, "192.0.2.7");
		datum_api_var_STRATUM_V2_ENDPOINT(buf, sizeof(buf), &vars);
		datum_test(!strncmp(buf, "stratum2+tcp://192.0.2.7:23335", 30) && (!buf[30] || buf[30] == '/'));
		
		memcpy(datum_config.stratum_v1_listen_addr, v1_addr, sizeof(v1_addr));
		memcpy(datum_config.stratum_v2_listen_addr, v2_addr, sizeof(v2_addr));
		datum_config.stratum_v1_listen_port = v1_port;
		datum_config.stratum_v2_listen_port = v2_port;
		global_sv2_app = saved_app;
	}
#endif
	
	// the channel layer this build has
	datum_sv2_channel_tests();
}
