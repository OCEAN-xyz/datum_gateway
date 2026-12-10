cmake_minimum_required(VERSION 3.13)

project(DATUM VERSION 0.5.1 LANGUAGES C)

# Enable C23 if supported, else fall back to C11 for compatibility
if(CMAKE_VERSION VERSION_LESS "3.21")
    # Older CMake: C23 not recognized; use C11
    set(CMAKE_C_STANDARD 11)
    set(CMAKE_C_STANDARD_REQUIRED ON)
else()
    # CMake 3.21+: C23 is available
    set(CMAKE_C_STANDARD 23)
    set(CMAKE_C_STANDARD_REQUIRED OFF)
endif()

option(ENABLE_API "Build API support." ON)
set(DATUM_SV2_BACKEND "sri" CACHE STRING "Stratum V2 protocol layer: sri (SRI's crates through libsv2_ffi: an installed one, or stratum-mining/sv2-ffi built here with cargo) or c (libsv2, Stratum V2 in C: an installed one, or vincenzopalazzo/libsv2 built here; no Rust, needs libsecp256k1 >= 0.4)")
set_property(CACHE DATUM_SV2_BACKEND PROPERTY STRINGS sri c)

include(GNUInstallDirs)

add_executable(datum_gateway
	src/datum_blocktemplates.c
	src/datum_coinbaser.c
	src/datum_conf.c
	src/datum_conf_tests.c
	src/datum_gateway.c
	src/datum_jsonrpc.c
	src/datum_logger.c
	src/datum_protocol.c
	src/datum_queue.c
	src/datum_sockets.c
	src/datum_stratum.c
	src/datum_stratum_dupes.c
	src/datum_stratum_tests.c
	src/datum_stratum_dupes_tests.c
	src/datum_submitblock.c
	src/datum_sv2.c
	src/datum_sv2_tests.c
	src/datum_utils.c
	src/datum_utils_tests.c
	src/thirdparty_base58.c
	src/thirdparty_segwit_addr.c
	${CMAKE_CURRENT_BINARY_DIR}/web_resources.h
)
install(TARGETS datum_gateway DESTINATION bin)

set(WEB_RESOURCES
	www/auth_failed.html
	www/home.html
	www/clients_top.html
	www/coinbaser_top.html
	www/config.html
	www/config_errors.html
	www/config_noauth_top.html
	www/config_restart.html
	www/threads_top.html
	www/foot.html
	www/assets/post.js
	www/assets/style.css
	www/assets/icons/datum_logo.svg
	www/assets/icons/favicon.ico
)

find_package(PkgConfig REQUIRED)
pkg_check_modules(CURL REQUIRED libcurl)
pkg_check_modules(JANSSON REQUIRED jansson)
if(ENABLE_API)
pkg_check_modules(MICROHTTPD REQUIRED libmicrohttpd)
endif()
pkg_check_modules(SODIUM REQUIRED libsodium)
find_package(Threads REQUIRED)

include(CheckFunctionExists)
include(CheckLibraryExists)
include(CMakePushCheckState)
cmake_push_check_state(RESET)
string(APPEND CMAKE_REQUIRED_FLAGS -Wno-error)

set(POW_LIBS "")
check_library_exists(m pow "" LIBM)
if(LIBM)
	list(APPEND POW_LIBS "m")
endif()

set(ARGP_LIBS "")
check_function_exists(argp_parse HAVE_ARGP_PARSE)
if(NOT HAVE_ARGP_PARSE)
	check_library_exists(argp argp_parse "" ARGP)
	if(NOT ARGP AND CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
		# Workaround bug where CMake doesn't check the standard install location on FreeBSD
		unset(ARGP CACHE)
		check_library_exists(argp argp_parse "/usr/local/lib" ARGP)
	endif()
	if(ARGP)
		list(APPEND ARGP_LIBS "argp")
	endif()
endif()

check_function_exists(epoll_wait HAVE_EPOLL_WAIT)
if(HAVE_EPOLL_WAIT)
	set(EPOLL_SHIM_INCLUDE_DIRS "")
	set(EPOLL_SHIM_LIBRARIES "")
else()
	pkg_check_modules(EPOLL_SHIM REQUIRED epoll-shim)
endif()

cmake_pop_check_state()

add_custom_target(generate_git_version
	BYPRODUCTS ${PROJECT_BINARY_DIR}/git_version.h
	COMMAND ${CMAKE_COMMAND} -DBUILD_INFO_HEADER_PATH=${PROJECT_BINARY_DIR}/git_version.h -DSOURCE_DIR=${PROJECT_SOURCE_DIR} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateBuildInfo.cmake
	DEPENDS cmake/script/GenerateBuildInfo.cmake
	COMMENT "Generating git_version.h"
	VERBATIM
)
add_dependencies(datum_gateway generate_git_version)

add_custom_command(
	OUTPUT web_resources.h
	COMMAND ${CMAKE_COMMAND} "-DINPUT_FILES=${WEB_RESOURCES}" -DOUTPUT_FILE=web_resources.h -DSOURCE_DIR=${PROJECT_SOURCE_DIR} -P ${PROJECT_SOURCE_DIR}/cmake/script/EmbedResources.cmake
	DEPENDS ${WEB_RESOURCES} cmake/script/EmbedResources.cmake
	VERBATIM
)

target_include_directories(datum_gateway
	PRIVATE
	$<BUILD_INTERFACE:${PROJECT_BINARY_DIR}>
	${EPOLL_SHIM_INCLUDE_DIRS}
	${CURL_INCLUDE_DIRS}
	${JANSSON_INCLUDE_DIRS}
	${SODIUM_INCLUDE_DIRS}
)
target_link_directories(datum_gateway
	PUBLIC
	${CURL_LIBRARY_DIRS}
	${JANSSON_LIBRARY_DIRS}
	${SODIUM_LIBRARY_DIRS}
)
target_link_libraries(datum_gateway
	PUBLIC
	${POW_LIBS}
	Threads::Threads
	${ARGP_LIBS}
	${EPOLL_SHIM_LIBRARIES}
	${CURL_LIBRARIES} ${CURL_LDFLAGS} ${CURL_LDFLAGS_OTHER}
	${JANSSON_LIBRARIES} ${JANSSON_LDFLAGS} ${JANSSON_LDFLAGS_OTHER}
	${SODIUM_LIBRARIES} ${SODIUM_LDFLAGS} ${SODIUM_LDFLAGS_OTHER}
)
target_compile_options(datum_gateway
	PUBLIC
	${CURL_CFLAGS} ${CURL_CFLAGS_OTHER}
	${JANSSON_CFLAGS} ${JANSSON_CFLAGS_OTHER}
	${SODIUM_CFLAGS} ${SODIUM_CFLAGS_OTHER}
)

# Stratum V2: src/datum_sv2.c runs on one of two protocol layers, picked
# with -DDATUM_SV2_BACKEND (see doc/STRATUM_V2.md).
#   sri  SRI's Rust crates behind their C API, libsv2_ffi
#        (stratum-mining/sv2-ffi): an installed one that pkg-config finds
#        as sv2_ffi, or else a pinned commit of sv2-ffi, which cargo
#        builds here.
#   c    libsv2 (vincenzopalazzo/libsv2), Stratum V2 in C, on libsodium
#        and libsecp256k1 >= 0.4 (ElligatorSwift arrived in 0.4.0): an
#        installed one that pkg-config finds as libsv2, or else a pinned
#        commit of libsv2, built here.  No Rust.
# Both layers take the message records, sv2_msg_*.h, from libsv2's headers.

set(sv2_clean_property ADDITIONAL_CLEAN_FILES)
if(CMAKE_VERSION VERSION_LESS "3.15")
	set(sv2_clean_property ADDITIONAL_MAKE_CLEAN_FILES)
endif()

function(datum_clean_sv2_path path)
	get_filename_component(real_path "${path}" REALPATH)
	foreach(checkout IN LISTS DATUM_LIBSV2_SOURCE_DIR DATUM_SV2_FFI_SOURCE_DIR)
		get_filename_component(checkout "${checkout}" REALPATH)
		string(FIND "${checkout}/" "${real_path}/" prefix)
		if(prefix EQUAL 0)
			return()
		endif()
	endforeach()
	if(NOT IS_SYMLINK "${path}" AND NOT EXISTS "${path}/.git")
		set_property(DIRECTORY APPEND PROPERTY ${sv2_clean_property} "${path}")
	endif()
endfunction()

# datum_fetch_pinned(<owner/repo> <commit> <sha256> <a file it has>
#                    <cache variable> <what else to try> <dir> <origin>)
# A library DATUM links before it has a release: the first configure
# downloads GitHub's archive of the pinned commit, checks it against its
# SHA-256 and unpacks it in the build directory's CMakeFiles, which git
# ignores; `make clean` removes it.  A checkout given in the
# cache variable is used instead, for a build without network access.
function(datum_fetch_pinned repo commit sha256 must_have srcdir_var else_hint out_dir out_origin)
	get_filename_component(name ${repo} NAME)
	set(${srcdir_var} "" CACHE PATH "A checkout of ${repo} to build instead of downloading it")
	if(${srcdir_var})
		get_filename_component(dir "${${srcdir_var}}" ABSOLUTE)
		set(origin "the checkout in ${dir}")
	else()
		set(dir ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/${name}-${commit})
		set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${dir}/${must_have}")
		datum_clean_sv2_path("${dir}")
		datum_clean_sv2_path("${dir}.tar.gz")
		set(origin "${repo} ${commit}")
		if(NOT EXISTS ${dir}/${must_have})
			set(archive ${dir}.tar.gz)
			message(STATUS "Downloading ${origin}")
			file(DOWNLOAD https://github.com/${repo}/archive/${commit}.tar.gz ${archive}
				INACTIVITY_TIMEOUT 60 STATUS status)
			list(GET status 0 code)
			if(NOT code EQUAL 0)
				list(GET status 1 error)
				file(REMOVE ${archive})
				message(FATAL_ERROR
					"Could not download ${origin}: ${error}. "
					"To build without it, configure with -D${srcdir_var}=<a checkout of that commit>, ${else_hint}.")
			endif()
			file(SHA256 ${archive} got)
			if(NOT "${got}" STREQUAL "${sha256}")
				file(REMOVE ${archive})
				message(FATAL_ERROR "The archive of ${origin} has SHA-256 ${got}, not ${sha256}")
			endif()
			execute_process(COMMAND ${CMAKE_COMMAND} -E tar xzf ${archive}
				WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles RESULT_VARIABLE extract)
			file(REMOVE ${archive})
			if(NOT extract EQUAL 0)
				message(FATAL_ERROR "Could not extract the archive of ${origin}")
			endif()
		endif()
	endif()
	if(NOT EXISTS ${dir}/${must_have})
		message(FATAL_ERROR "${dir} has no ${must_have}: ${srcdir_var} must be a checkout of ${repo}")
	endif()
	set(${out_dir} ${dir} PARENT_SCOPE)
	set(${out_origin} ${origin} PARENT_SCOPE)
endfunction()

# libsv2 v0.1.0, by its commit and the SHA-256 of GitHub's archive of it.
set(LIBSV2_COMMIT f0c268acf516c96f059e540a2f3e89ca49137954)
set(LIBSV2_SHA256 e9431b159969e1a2a0f6ecb31e9b53c857bba47c32ea8d0dc6b8b1123ce34960)
pkg_check_modules(LIBSV2 QUIET libsv2>=0.1.0)
if(LIBSV2_FOUND)
	set(LIBSV2_ORIGIN "libsv2 ${LIBSV2_VERSION} from pkg-config")
	set(LIBSV2_HEADERS ${LIBSV2_INCLUDE_DIRS})
else()
	datum_fetch_pinned(vincenzopalazzo/libsv2 ${LIBSV2_COMMIT} ${LIBSV2_SHA256} src/sv2_noise.h DATUM_LIBSV2_SOURCE_DIR
		"or install libsv2 where pkg-config finds it" LIBSV2_DIR LIBSV2_ORIGIN)
	set(LIBSV2_HEADERS ${LIBSV2_DIR}/src)
endif()

if(DATUM_SV2_BACKEND STREQUAL "c")
	pkg_check_modules(SECP256K1 REQUIRED libsecp256k1>=0.4.0)
	target_sources(datum_gateway PRIVATE
		src/sv2/datum_sv2_channel.c
		src/sv2/datum_sv2_keys.c
	)
	# src/sv2 has the gateway's side of the layer, which includes the
	# gateway's headers from src
	target_include_directories(datum_gateway PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
	if(LIBSV2_FOUND)
		target_include_directories(datum_gateway PRIVATE ${LIBSV2_INCLUDE_DIRS})
		target_link_directories(datum_gateway PUBLIC ${LIBSV2_LIBRARY_DIRS})
		target_link_libraries(datum_gateway PUBLIC ${LIBSV2_LIBRARIES} ${LIBSV2_LDFLAGS} ${LIBSV2_LDFLAGS_OTHER})
		target_compile_options(datum_gateway PUBLIC ${LIBSV2_CFLAGS_OTHER})
	else()
		add_subdirectory(${LIBSV2_DIR} ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/libsv2 EXCLUDE_FROM_ALL)
		target_link_libraries(datum_gateway PUBLIC libsv2::sv2)
	endif()
	message(STATUS "Stratum V2 protocol layer: libsv2 from ${LIBSV2_ORIGIN}")
	set(SV2_PREVIEW
		"Stratum V2 layer: c, libsv2 (Stratum V2 in C, no Rust)"
		"  libsv2:         ${LIBSV2_ORIGIN}"
		"  libsecp256k1:   ${SECP256K1_VERSION}"
		"  libsodium:      ${SODIUM_VERSION}"
		"  Switch to SRI's Rust crates with -DDATUM_SV2_BACKEND=sri (needs libsv2_ffi, or cargo and Rust 1.75 or newer to build it)"
	)
elseif(DATUM_SV2_BACKEND STREQUAL "sri")
	target_sources(datum_gateway PRIVATE
		src/sv2_sri/datum_sv2_channel_sri.c
		src/sv2_sri/sv2_backend_sri.c
	)
	# src/sv2_sri goes first: its sv2_noise.h and secp256k1.h stand in for
	# libsv2's and libsecp256k1's; the message records come from libsv2's
	# headers and the gateway's headers from src.  No part of libsv2 is
	# built, and no libsecp256k1 is needed.
	target_include_directories(datum_gateway PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}/src/sv2_sri
		${LIBSV2_HEADERS}
		${CMAKE_CURRENT_SOURCE_DIR}/src
	)
	# The Rust static library keeps each function in its own section, so the
	# linker can drop what the gateway never calls: the client side of the
	# channels, most of the bitcoin crate with its own copy of libsecp256k1,
	# and the tables libsecp256k1 verifies signatures with, three quarters
	# of the binary
	include(CheckCSourceCompiles)
	set(CMAKE_REQUIRED_FLAGS "-Wl,--gc-sections")
	check_c_source_compiles("int main(void) { return 0; }" DATUM_LINKER_GC_SECTIONS)
	unset(CMAKE_REQUIRED_FLAGS)
	if(DATUM_LINKER_GC_SECTIONS)
		target_link_options(datum_gateway PRIVATE -Wl,--gc-sections)
		set(SV2_FFI_LINK_TEXT "-Wl,--gc-sections")
	else()
		set(SV2_FFI_LINK_TEXT "(none: the linker has no --gc-sections)")
	endif()
	pkg_check_modules(SV2_FFI QUIET sv2_ffi)
	if(SV2_FFI_FOUND)
		message(STATUS "Stratum V2 protocol layer: libsv2_ffi ${SV2_FFI_VERSION} from pkg-config")
		target_include_directories(datum_gateway PRIVATE ${SV2_FFI_INCLUDE_DIRS})
		target_link_directories(datum_gateway PUBLIC ${SV2_FFI_LIBRARY_DIRS})
		target_link_libraries(datum_gateway PUBLIC ${SV2_FFI_LIBRARIES} ${SV2_FFI_LDFLAGS} ${SV2_FFI_LDFLAGS_OTHER})
		target_compile_options(datum_gateway PUBLIC ${SV2_FFI_CFLAGS} ${SV2_FFI_CFLAGS_OTHER})
		set(SV2_PREVIEW
			"Stratum V2 layer: sri, SRI's Rust crates through an installed libsv2_ffi"
			"  libsv2_ffi:     ${SV2_FFI_VERSION}, found by pkg-config (no Rust is built here)"
			"  libsv2:         ${LIBSV2_ORIGIN} (its message records only)"
			"  Link options:   ${SV2_FFI_LINK_TEXT}"
			"  Switch to libsv2 with -DDATUM_SV2_BACKEND=c (no Rust, needs libsecp256k1 0.4 or newer)"
		)
	else()
		find_program(CARGO cargo HINTS $ENV{CARGO_HOME}/bin $ENV{HOME}/.cargo/bin)
		get_filename_component(CARGO_BIN_DIR "${CARGO}" DIRECTORY)
		find_program(RUSTC rustc HINTS ${CARGO_BIN_DIR})
		if(NOT CARGO OR NOT RUSTC)
			message(FATAL_ERROR
				"The sri Stratum V2 protocol layer links libsv2_ffi (stratum-mining/sv2-ffi): "
				"an installed one that pkg-config finds as sv2_ffi, or one built here with "
				"cargo (Rust 1.75 or newer). Neither was found. Install one of them, "
				"or configure with -DDATUM_SV2_BACKEND=c to build the C layer, libsv2, which needs no Rust.")
		endif()
		# SRI has not tagged a release of sv2-ffi yet: the commit DATUM is
		# built and tested with.  cargo then fetches the crates its
		# Cargo.lock pins.
		set(SV2_FFI_COMMIT 3ac5f2af025395b0d3d6af621e34121d9e009f2c)
		set(SV2_FFI_SHA256 ef3abc926ad43b2268c8509bfe9f6d87726347dc4e0188e01ae22469e334448d)
		datum_fetch_pinned(stratum-mining/sv2-ffi ${SV2_FFI_COMMIT} ${SV2_FFI_SHA256} Cargo.toml DATUM_SV2_FFI_SOURCE_DIR
			"install libsv2_ffi where pkg-config finds it, or build the C layer with -DDATUM_SV2_BACKEND=c" SV2_FFI_DIR SV2_FFI_ORIGIN)
		message(STATUS "Stratum V2 protocol layer: libsv2_ffi from ${SV2_FFI_ORIGIN}, built with ${CARGO}")
		set(SV2_FFI_TARGET_DIR ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/sv2-ffi)
		datum_clean_sv2_path("${SV2_FFI_TARGET_DIR}")
		set(SV2_FFI_LIB ${SV2_FFI_TARGET_DIR}/release/${CMAKE_STATIC_LIBRARY_PREFIX}sv2_ffi${CMAKE_STATIC_LIBRARY_SUFFIX})
		# A static library does not record the system libraries it needs;
		# rustc prints them for an empty crate, which needs the same ones.
		# Only the list it prints is kept: the empty crate and the library
		# rustc makes of it, about 24 MB, are removed.
		set(SV2_FFI_PROBE ${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/sv2_ffi_native_libs)
		file(WRITE ${SV2_FFI_PROBE}.rs "")
		execute_process(
			COMMAND ${RUSTC} --crate-type staticlib --crate-name sv2_ffi_native_libs --print native-static-libs
				-o ${SV2_FFI_PROBE}.a ${SV2_FFI_PROBE}.rs
			RESULT_VARIABLE RUSTC_RESULT
			ERROR_VARIABLE RUSTC_OUTPUT
		)
		file(REMOVE ${SV2_FFI_PROBE}.rs ${SV2_FFI_PROBE}.a)
		if(NOT RUSTC_RESULT EQUAL 0 OR NOT RUSTC_OUTPUT MATCHES "native-static-libs: ([^\r\n]*)")
			message(FATAL_ERROR "rustc did not report the system libraries a Rust static library needs:\n${RUSTC_OUTPUT}")
		endif()
		separate_arguments(SV2_FFI_NATIVE_LIBS UNIX_COMMAND "${CMAKE_MATCH_1}")
		list(REMOVE_DUPLICATES SV2_FFI_NATIVE_LIBS)
		file(GLOB_RECURSE SV2_FFI_SOURCES CONFIGURE_DEPENDS ${SV2_FFI_DIR}/src/*.rs)
		# libsecp256k1's small precomputed tables.  With --gc-sections the
		# linker keeps one table only, the one keys and signatures are made
		# with, 32 KB instead of 64 KB; without it the two copies of
		# libsecp256k1 keep theirs, 2 MB larger than the small ones.  Only the
		# Noise handshake uses them, once per connection, and the small ones
		# make it about 0.2 ms slower
		set(SV2_FFI_FEATURES "secp256k1/lowmemory,bitcoin/secp-lowmemory")
		add_custom_command(
			OUTPUT ${SV2_FFI_LIB}
			# cargo runs its own jobs: make's jobserver is not passed to a
			# USES_TERMINAL command
			COMMAND ${CMAKE_COMMAND} -E env --unset=MAKEFLAGS --unset=MFLAGS CARGO_TARGET_DIR=${SV2_FFI_TARGET_DIR}
				${CARGO} build --release --locked --lib --features ${SV2_FFI_FEATURES} --manifest-path ${SV2_FFI_DIR}/Cargo.toml
			# this file too: make does not run the command again when only its
			# arguments, such as the features, change
			DEPENDS ${SV2_FFI_SOURCES} ${SV2_FFI_DIR}/Cargo.toml ${SV2_FFI_DIR}/Cargo.lock ${CMAKE_CURRENT_LIST_FILE}
			COMMENT "Building the Stratum V2 protocol layer, sv2-ffi, with cargo"
			USES_TERMINAL
			VERBATIM
		)
		add_custom_target(sv2_ffi_lib DEPENDS ${SV2_FFI_LIB})
		add_dependencies(datum_gateway sv2_ffi_lib)
		target_include_directories(datum_gateway PRIVATE ${SV2_FFI_DIR}/include)
		target_link_libraries(datum_gateway PUBLIC ${SV2_FFI_LIB} ${SV2_FFI_NATIVE_LIBS})
		execute_process(COMMAND ${CARGO} --version OUTPUT_VARIABLE CARGO_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
		execute_process(COMMAND ${RUSTC} --version OUTPUT_VARIABLE RUSTC_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
		string(REPLACE ";" " " SV2_FFI_NATIVE_LIBS_TEXT "${SV2_FFI_NATIVE_LIBS}")
		if(DEFINED ENV{RUSTFLAGS})
			set(SV2_RUSTFLAGS "$ENV{RUSTFLAGS}")
		else()
			set(SV2_RUSTFLAGS "(not set)")
		endif()
		set(SV2_PREVIEW
			"Stratum V2 layer: sri, SRI's Rust crates through libsv2_ffi, built here with cargo"
			"  libsv2:         ${LIBSV2_ORIGIN} (its message records only)"
			"  sv2-ffi:        ${SV2_FFI_ORIGIN}"
			"  cargo:          ${CARGO_VERSION} (${CARGO})"
			"  rustc:          ${RUSTC_VERSION}"
			"  Rust build:     cargo build --release --locked --features ${SV2_FFI_FEATURES} (profile.release in sv2-ffi's Cargo.toml)"
			"  RUSTFLAGS:      ${SV2_RUSTFLAGS} at configure time (cargo reads it from the build's environment)"
			"  System libs:    ${SV2_FFI_NATIVE_LIBS_TEXT}"
			"  Link options:   ${SV2_FFI_LINK_TEXT}"
			"  Switch to libsv2 with -DDATUM_SV2_BACKEND=c (no Rust, needs libsecp256k1 0.4 or newer)"
		)
	endif()
else()
	message(FATAL_ERROR "DATUM_SV2_BACKEND must be sri or c, not '${DATUM_SV2_BACKEND}'")
endif()

# `make preview` (or `cmake --build <dir> --target preview`) prints what
# this configuration builds: the Stratum V2 protocol layer, Rust or C, with
# its toolchain, and the C compiler and flags.  It builds nothing.
string(TOUPPER "${CMAKE_BUILD_TYPE}" PREVIEW_BUILD_TYPE)
if(PREVIEW_BUILD_TYPE)
	set(PREVIEW_BUILD "${CMAKE_BUILD_TYPE}")
else()
	set(PREVIEW_BUILD "(none set)")
endif()
if(DEFINED CMAKE_C_EXTENSIONS AND NOT CMAKE_C_EXTENSIONS)
	set(PREVIEW_STD "c${CMAKE_C_STANDARD}")
else()
	set(PREVIEW_STD "gnu${CMAKE_C_STANDARD}")
endif()
if(NOT CMAKE_C_STANDARD_REQUIRED)
	string(APPEND PREVIEW_STD ", or an older standard if the compiler lacks it")
endif()
string(STRIP "${CMAKE_C_FLAGS} ${CMAKE_C_FLAGS_${PREVIEW_BUILD_TYPE}}" PREVIEW_C_FLAGS)
if(NOT PREVIEW_C_FLAGS)
	set(PREVIEW_C_FLAGS "(none)")
endif()
set(PREVIEW_LINES
	"DATUM Gateway ${PROJECT_VERSION} build preview (nothing is built)"
	"C compiler:       ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION} (${CMAKE_C_COMPILER})"
	"C standard:       ${PREVIEW_STD}"
	"Build type:       ${PREVIEW_BUILD}"
	"C flags:          ${PREVIEW_C_FLAGS}"
	"JSON API:         ${ENABLE_API}"
	${SV2_PREVIEW}
)
set(PREVIEW_COMMANDS)
foreach(line IN LISTS PREVIEW_LINES)
	list(APPEND PREVIEW_COMMANDS COMMAND ${CMAKE_COMMAND} -E echo "${line}")
endforeach()
add_custom_target(preview ${PREVIEW_COMMANDS} VERBATIM)

if(ENABLE_API)
	target_sources(datum_gateway PRIVATE src/datum_api.c src/datum_json_api.c)
	target_include_directories(datum_gateway PRIVATE ${MICROHTTPD_INCLUDE_DIRS})
	target_link_directories(datum_gateway PUBLIC ${MICROHTTPD_LIBRARY_DIRS})
	target_link_libraries(datum_gateway PUBLIC ${MICROHTTPD_LIBRARIES} ${MICROHTTPD_LDFLAGS} ${MICROHTTPD_LDFLAGS_OTHER})
	target_compile_options(datum_gateway PUBLIC
		-DENABLE_API
		${MICROHTTPD_CFLAGS} ${MICROHTTPD_CFLAGS_OTHER}
	)
endif()

install(FILES README.md CONTRIBUTING.md SECURITY.md LICENSE DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES doc/DATUM_recommended_setup-network_diagram.svg DESTINATION ${CMAKE_INSTALL_DOCDIR}/doc)
install(FILES doc/INSTALL.md doc/OPTIMIZATIONS.md doc/STRATUM_V2.md doc/usernames.md doc/json_api.md doc/original.md doc/original.txt DESTINATION ${CMAKE_INSTALL_DOCDIR}/doc)

set(PREGEN_DOC ${CMAKE_SOURCE_DIR}/doc/example_datum_gateway_config.json)
install(FILES ${PREGEN_DOC} DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES ${PREGEN_DOC} DESTINATION ${CMAKE_INSTALL_DOCDIR}/doc)

if(NOT CMAKE_CROSSCOMPILING)
	set(GENERATED_DOC ${CMAKE_BINARY_DIR}/CMakeFiles/generated_example_datum_gateway_config.json)
	
	add_custom_command(
		TARGET datum_gateway
		POST_BUILD
		COMMAND ${CMAKE_COMMAND} -DDATUM_GATEWAY=$<TARGET_FILE:datum_gateway> -DGENERATED_DOC=${GENERATED_DOC} -DPREGEN_DOC=${PREGEN_DOC} -P ${PROJECT_SOURCE_DIR}/cmake/script/VerifyExample.cmake
		COMMENT "Verifying pre-generated documentation is up-to-date"
		VERBATIM
	)
endif()
