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
 * Copyright (c) 2024 Bitcoin Ocean, LLC & Jason Hughes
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

#ifndef _DATUM_API_H_
#define _DATUM_API_H_

#ifdef ENABLE_API
#include <microhttpd.h>
#endif

#include "datum_stratum.h"

typedef struct {
	int STRATUM_ACTIVE_THREADS;
	int STRATUM_TOTAL_CONNECTIONS;
	int STRATUM_TOTAL_SUBSCRIPTIONS;
	double STRATUM_HASHRATE_ESTIMATE;
	
	int STRATUM_V2_ACTIVE_THREADS;
	int STRATUM_V2_TOTAL_CONNECTIONS;
	int STRATUM_V2_TOTAL_CHANNELS;
	double STRATUM_V2_HASHRATE_ESTIMATE;
	char request_host[256];
	
	T_DATUM_STRATUM_JOB *sjob;
} T_DATUM_API_DASH_VARS;

#ifdef ENABLE_API
typedef struct MHD_Response *(*create_response_func_t)();
#endif

typedef void (*DATUM_API_VarFunc)(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);
typedef size_t (*DATUM_API_VarFillFunc)(const char *var_start, size_t var_name_len, char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);

typedef struct {
	const char *var_name;
	DATUM_API_VarFunc func;
} DATUM_API_VarEntry;

extern const char *cbnames[];
extern const size_t cbnames_count;

#ifdef ENABLE_API
int datum_api_submit_uncached_response(struct MHD_Connection * const connection, const unsigned int status_code, struct MHD_Response * const response);
bool datum_api_check_admin_password_httponly(struct MHD_Connection * const connection, const create_response_func_t auth_failure_response_creator);

struct MHD_Response *datum_api_create_response_authfail_clients();
#endif

#ifdef DATUM_API_FOR_UMBREL
void datum_api_var_DATUM_SHARES_ACCEPTED(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);
void datum_api_var_DATUM_SHARES_REJECTED(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);

void datum_api_var_STRATUM_JOB_BLOCK_VALUE(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);
#endif

void datum_api_json_modify_new(const char * const category, const char * const key, json_t * const val);
void *datum_restart_thread(void *ptr);
bool datum_api_json_write();
void datum_api_dash_stats(T_DATUM_API_DASH_VARS *dashdata);

// The miner records behind a client slot of either Stratum server: a V1
// client has one, an SV2 client one per open mining channel, or its
// connection's record (not subscribed) when it has none.  Start with
// *pos = 0 and call until it returns NULL.
T_DATUM_MINER_DATA *datum_api_next_miner(const T_DATUM_SOCKET_APP *app, T_DATUM_CLIENT_DATA *c, int *pos);

// The Status page's endpoint URIs, exported for --test
void datum_api_var_STRATUM_V1_ENDPOINT(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);
void datum_api_var_STRATUM_V2_ENDPOINT(char *buffer, size_t buffer_size, const T_DATUM_API_DASH_VARS *vardata);

int datum_api_init(void);
size_t strncpy_html_escape(char *dest, const char *src, size_t n);

#endif
