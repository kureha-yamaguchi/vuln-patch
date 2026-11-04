#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: reach r_buf_read along a NON-PE route.
//
// The call graph shows r_buf_read is reached from the FLIRT (IDA signature)
// parser: read_byte / parse_header / parse_v6_v7_header / parse_v8_v9_header /
// parse_v10_header / flirt_parse all call r_buf_read with lengths derived from
// file-controlled header fields. The root cause (r_buf_read never rejects a
// negative/underflowed len before memset(buf+r, .., len-r)) is callee-side, so
// any caller that forwards an attacker-chosen count exposes the same bug.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC anchor
// (o malloc:// + r_io_write_at + oba 0) so the recorded PE certificate PoC
// still reaches bin_pe_get_certificate -> r_buf_read. Then we EXPLORE: write
// the same fuzz bytes into a second malloc:// file shaped as an IDA FLIRT
// signature and parse it with the zignature-flirt loader, driving the FLIRT
// r_buf_read callers with a file-derived length the fuzzer fully controls.

static RCore *g_core = NULL;

static void init_once() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_once();
	if (!g_core) {
		return 0;
	}
	RCore *r = g_core;

	// ---- NEW ROUTE: drive the FLIRT parser (flirt_parse -> parse_*_header
	// -> read_byte -> r_buf_read) with a file-derived length. ----
	//
	// Build an IDA FLIRT container in-memory: magic "IDASGN" then a version
	// byte. The version selects which parse_vN header path runs, and the
	// bytes after the magic feed the header fields (including the counts /
	// sizes that become r_buf_read lengths). We splice the fuzz bytes in and
	// let the version byte be fuzzer-controlled via data[0], so mutations
	// sweep across parse_header / parse_v6_v7 / parse_v8_v9 / parse_v10.
	{
		static const char magic[] = "IDASGN";
		size_t hdr = sizeof(magic) - 1; // 6 bytes, no NUL
		size_t flen = hdr + size;
		ut8 *fbuf = (ut8 *)malloc(flen ? flen : 1);
		if (fbuf) {
			memcpy(fbuf, magic, hdr);
			if (size) {
				memcpy(fbuf + hdr, data, size);
			}
			r_core_cmdf(r, "o malloc://%d", (int)flen);
			r_io_write_at(r->io, 0, fbuf, flen);
			// zfd/zf* : load FLIRT signatures from the current io.
			// This forwards file-derived counts into flirt_parse's
			// r_buf_read calls. Several zignature subcommands route
			// through the flirt loader; drive a couple.
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "zfd");
			r_core_cmd0(r, "zf.");
			free(fbuf);
		}
	}

	// ---- ANCHOR: reference harness byte-to-API mapping, verbatim. ----
	// The recorded PoC crashes here on the vulnerable build the instant it
	// reaches bin_pe_get_certificate -> r_buf_read via the PE SECURITY
	// data-directory Size underflow. On the fixed build this returns and the
	// FLIRT route above has already run, so the fuzzer explores both.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	return 0;
}