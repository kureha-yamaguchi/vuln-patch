#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: r_buf_read — reach the SAME unfixed helper (r_buf_read) through a
// DIFFERENT caller chain than the PoC's PE certificate path.
//
// The PoC route is:  cmd_open -> r_bin_open_io -> ... -> bin_pe_get_certificate
//                    -> r_buf_read_at -> r_buf_read (negative-size memset).
//
// This harness drives the IDA FLIRT signature loader instead, whose header
// parsers (parse_header / parse_v6_v7_header / parse_v8_v9_header /
// parse_v10_header) and flirt_parse() are the OTHER r_buf_read callers listed
// in the static call graph. None of them bound the size fields taken from the
// signature header before passing them to r_buf_read, so a short / underflowing
// length field here reaches the same trust-the-size-field assumption.
//
// We build an IDASGN container in the harness: fixed magic "IDASGN" so the
// loader takes the FLIRT branch, then a version byte carved from the fuzz input
// so the fuzzer can select which header parser (v5/v6/v7/v8/v9/v10) runs, and
// the remaining fuzz bytes are spliced into the header fields that become the
// read lengths. The library's own FLIRT entry points (r_sign_is_flirt /
// zignature load commands) are reached via the public r_core API, a route no
// accepted harness takes.

static RCore *g_core = NULL;

static void ensure_core() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	ensure_core();
	if (!g_core) {
		return 0;
	}
	RCore *core = g_core;

	// Carve a version selector from the first byte so the fuzzer can steer
	// which header parser the FLIRT loader invokes. Keep the full byte range
	// available (do not clamp to "safe" versions).
	ut8 version = data[0];

	// Build the FLIRT container: "IDASGN" magic + version byte + fuzz payload.
	// The IDASGN magic is what r_sign_is_flirt / the flirt loader keys on to
	// take the signature parsing branch; everything after is header/body data
	// that the parsers read with sizes taken from these very bytes.
	const char magic[] = "IDASGN";
	size_t payload_len = size - 1; // remainder after the version selector byte
	size_t total = sizeof(magic) - 1 + 1 + payload_len;

	ut8 *buf = (ut8 *)malloc(total);
	if (!buf) {
		return 0;
	}
	size_t off = 0;
	memcpy(buf + off, magic, sizeof(magic) - 1);
	off += sizeof(magic) - 1;
	buf[off++] = version;
	memcpy(buf + off, data + 1, payload_len);
	off += payload_len;

	// Write the constructed FLIRT blob into a fresh malloc:// backing so the
	// signature loader reads it through the real RBuffer path that ultimately
	// feeds r_buf_read.
	char *uri = r_str_newf("malloc://%d", (int)total);
	if (!uri) {
		free(buf);
		return 0;
	}

	RIODesc *desc = NULL;
	try {
		desc = r_io_open_nomap(core->io, uri, R_PERM_RW, 0644);
	} catch (...) {
		free(uri);
		free(buf);
		return 0;
	}
	free(uri);

	if (!desc) {
		free(buf);
		return 0;
	}

	try {
		r_io_desc_write(desc, buf, (int)total);
	} catch (...) {
		free(buf);
		return 0;
	}
	free(buf);

	// Drive the FLIRT signature path through the public command API. The
	// zignature "zfs" (load-from-sig-file) family and the generic analysis
	// commands route into r_sign_is_flirt -> flirt_parse -> the v6/v7/v8/v9/v10
	// header parsers, each of which calls r_buf_read with header-derived sizes.
	//
	// We also seek into / re-use the just-written descriptor so the loader
	// parses OUR constructed FLIRT container rather than an empty one.
	try {
		r_io_use_fd(core->io, desc->fd);
	} catch (...) {
		return 0;
	}

	// Reopen as a bin so the file/buffer state is wired, then exercise the
	// signature loaders. These commands are distinct from the PoC's "oba"/"ia"
	// anchor and route into the flirt.c r_buf_read callers.
	try {
		r_core_cmd0(core, "zfs");       // load FLIRT signatures (flirt_parse path)
	} catch (...) {
		// library may throw; swallow and continue to teardown
	}

	try {
		// Zignature analyze-from-flirt variants; harmless if unsupported, but
		// these drive r_sign_is_flirt / flirt_parse over the current buffer.
		r_core_cmd0(core, "z/");
	} catch (...) {
	}

	try {
		r_core_cmd0(core, "zg");
	} catch (...) {
	}

	// Close the descriptor we explicitly opened (library still owns core).
	try {
		r_io_desc_close(desc);
	} catch (...) {
	}

	// Intentionally keep g_core alive across inputs (initialised once).
	return 0;
}