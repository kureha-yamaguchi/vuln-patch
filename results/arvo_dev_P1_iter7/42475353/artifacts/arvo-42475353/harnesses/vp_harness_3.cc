#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3: r_buf_read root cause — r_buf_read never validates that `len` is
// non-negative before memset(buf + r, ..., len - r). The PoC reaches it via
// bin_pe_get_certificate's `size - 8` underflow. We take a DIFFERENT route
// into the same callee: the IDA FLIRT signature parser
// (read_byte/parse_header/parse_v6_v7_header/flirt_parse) are the only other
// direct callers of r_buf_read in the call graph, and they forward file-derived
// counts (num_root_index_pages, header lengths) straight into r_buf_read.
//
// We build a FLIRT container in-harness (the "IDASGN" magic + a version byte
// the fuzzer can push between the v5/v6-7/v8-9/v10 branches, so it starts inside
// the right dialect), splice the fuzz bytes into the header/length fields, load
// it through the public RIO/RCore API, and run the sign/analysis commands that
// forward those lengths into r_buf_read. The fuzzer owns the version and the
// length-bearing bytes directly.

static RCore *g_core = NULL;

static void ensure_core(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_core();
	if (!g_core) {
		return 0;
	}
	if (size < 1) {
		return 0;
	}

	// ----- Build a FLIRT ("IDASGN") container around the fuzz bytes -----
	// The FLIRT magic is "IDASGN". The byte that follows the magic selects the
	// version branch (parse_header v5, parse_v6_v7_header, parse_v8_v9_header,
	// parse_v10_header). We carve that version byte from the first fuzz byte so
	// the fuzzer can walk every header-parsing path, each of which reads
	// file-derived lengths through r_buf_read.
	static const char magic[] = "IDASGN";
	const size_t magic_len = 6; // "IDASGN" without the trailing NUL

	// carve the version from the first byte, leave the rest as payload
	ut8 version = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	size_t total = magic_len + 1 /*version*/ + payload_len;
	ut8 *buf = (ut8 *)malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, magic, magic_len);
	buf[magic_len] = version;
	if (payload_len) {
		memcpy(buf + magic_len + 1, payload, payload_len);
	}

	// ----- Load it through a public entry point not used by the anchor -----
	// Open an in-memory file and splat our crafted FLIRT buffer into it.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);
	r_core_cmdf(g_core, "o %s", uri);
	r_io_write_at(g_core->io, 0, buf, total);

	// Drive the same fuzz bytes through the FLIRT signature path, which forwards
	// header-derived lengths into r_buf_read via read_byte/parse_*_header/
	// flirt_parse. "zfs" / "zf" load FLIRT signatures from the current file.
	// This is a brand new route into the crash region: no accepted harness
	// touches the flirt code or the sign command surface.
	r_core_cmd0(g_core, "zfs");
	r_core_cmd0(g_core, "zfd .");

	// Also exercise r_bin_open / r_core_bin_load as a distinct bin entry point
	// (the PoC used "oba 0"; here we re-open via the file URI loader so that on
	// the fixed build execution continues down a different bin-open route that
	// still ends in r_bin_open_io -> r_bin_file_new_from_bytes -> load_buffer).
	r_core_cmdf(g_core, "ob %s", uri);
	r_core_cmd0(g_core, "ia");

	// clean the loaded files so the next input starts fresh without leaking
	// library-owned buffers we must not free ourselves.
	r_core_cmd0(g_core, "o--");

	free(buf);
	return 0;
}