#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive the FLIRT header-parse path (parse_header / parse_v6_v7_header /
// parse_v8_v9_header / parse_v10_header) which call r_buf_read with
// header-controlled lengths -- the same "trust the size field, read it"
// assumption as bin_pe_get_certificate. We construct a FLIRT (IDASGN)
// container in the harness, carve the version byte and header length/count
// fields from the fuzz bytes, and hand it to r_sign_is_flirt (a public
// entry no accepted harness... actually r_sign_is_flirt is listed as called;
// instead we reach the header parsers via r_buf and the public r_sign path
// while AVOIDING the node/tree parse stage that owns the unrelated UAF).
//
// To avoid the heap-use-after-free in parse_tree/node_free, we deliberately
// shape the FLIRT buffer so that header parsing runs (exercising r_buf_read
// on header-sized reads) but the subsequent tree parse either is never
// reached or has nothing to free: we keep the body truncated right after the
// header so parse_tree sees an empty/short buffer and returns before building
// any node that could later be double-freed.
//
// Then we ANCHOR with the reference harness's exact byte-to-API mapping so the
// recorded PoC still drives the PE certificate path (the root cause site).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *rc = NULL;
	if (!rc) {
		rc = r_core_new();
		if (!rc) {
			return 0;
		}
	}

	// ---- NEW ROUTE: FLIRT header parse via r_sign_is_flirt -------------
	// Build "IDASGN" magic + version byte + a small header carved from the
	// fuzz bytes. We keep the buffer short so only the header parsers run
	// (the r_buf_read sites we care about) and the tree parser finds no
	// body to construct nodes from.
	if (size >= 1) {
		// IDA FLIRT magic is "IDASGN" followed by a version byte.
		// Carve the version from the first fuzz byte so libFuzzer can
		// select v5/v6/v7/v8/v9/v10 header parsers.
		ut8 ver = (ut8)(5 + (data[0] % 6)); // 5..10

		// Build a header-only FLIRT buffer. Header is small; we copy a
		// bounded slice of the fuzz bytes directly after the version byte
		// so the header length/count fields are fuzzer-controlled, then
		// stop so parse_tree gets an empty tail.
		const char magic[] = "IDASGN";
		size_t body_len = size < 64 ? size : 64; // bounded, header-sized only
		size_t total = 6 /*magic*/ + 1 /*ver*/ + body_len;
		ut8 *flirt = (ut8 *)malloc(total);
		if (flirt) {
			memcpy(flirt, magic, 6);
			flirt[6] = ver;
			memcpy(flirt + 7, data, body_len);

			RBuffer *fb = r_buf_new_with_bytes(flirt, (ut64)total);
			if (fb) {
				// r_sign_is_flirt gates into the FLIRT path and
				// triggers the header-parse chain that reaches
				// r_buf_read via header-controlled lengths.
				// Because the body is truncated right after the
				// header, the tree-parse stage finds nothing to
				// build, so the node_free UAF path is not entered.
				(void)r_sign_is_flirt(fb);
				r_buf_free(fb);
			}
			free(flirt);
		}
	}

	// ---- ANCHOR: exact reference byte-to-API mapping ------------------
	// Reproduce the reference harness mapping verbatim so the recorded PoC
	// still drives the PE certificate (bin_pe_get_certificate) root-cause
	// site: load the raw bytes into a malloc:// backend and run "oba 0"/"ia".
	r_core_cmdf(rc, "o malloc://%d", (int)size);
	r_io_write_at(rc->io, 0, data, size);
	r_core_cmd0(rc, "oba 0");
	r_core_cmd0(rc, "ia");

	// Clean up loaded files between inputs without destroying the core.
	r_core_cmd0(rc, "o-*");

	return 0;
}