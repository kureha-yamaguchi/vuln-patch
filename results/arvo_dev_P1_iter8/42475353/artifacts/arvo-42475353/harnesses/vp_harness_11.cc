#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: drive the FLIRT path via the public r_sign_is_flirt(RBuffer*) entry.
// This is a sibling route into the unfixed r_buf_read family: r_sign_is_flirt
// is the public gate into flirt_parse, and both reach r_buf_read with
// header-derived lengths. No accepted harness calls r_sign_is_flirt / the
// FLIRT path, so this opens a new route into the region.
//
// We build an IDASGN-prefixed buffer in the harness (fixed magic + a fuzzer
// controlled version byte and header bytes), and give the library a real
// in-memory RBuffer. We then also drive the parsed state deeper by asking
// radare2 to analyse the same bytes as a FLIRT signature via the core API.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Build a FLIRT container: "IDASGN" magic + a version byte, then splice
	// the fuzz bytes into the rest of the header so the fuzzer starts inside
	// the right dialect. Give the whole range to the version/header fields.
	static const char magic[6] = { 'I', 'D', 'A', 'S', 'G', 'N' };

	size_t total = 6 + size;
	ut8 *blob = (ut8 *)malloc(total ? total : 1);
	if (!blob) {
		return 0;
	}
	memcpy(blob, magic, 6);
	if (size) {
		memcpy(blob + 6, data, size);
	}

	// Primary route: public r_sign_is_flirt on a fresh in-memory RBuffer.
	// r_buf_read advances the cursor, so each call needs its own buffer;
	// we never assume a fixed read offset here.
	int ver = 0;
	RBuffer *buf = NULL;
	try {
		buf = r_buf_new_with_bytes(blob, (ut64)total);
		if (buf) {
			ver = r_sign_is_flirt(buf);
			r_buf_free(buf);
			buf = NULL;
		}
	} catch (...) {
		if (buf) {
			r_buf_free(buf);
		}
		free(blob);
		return 0;
	}

	// Metamorphic oracle: r_sign_is_flirt reports a version iff the magic
	// matches. We always emit "IDASGN", so a non-false verdict must equal the
	// 7th byte of the blob (the version field right after the 6-byte magic),
	// which the library reads as header->version. If it reported a version
	// that is NOT the byte we supplied, the read desynced from the header.
	if (ver != 0 && total > 6) {
		if ((unsigned)(ver & 0xff) != (unsigned)blob[6]) {
			fprintf(stderr, "[oracle:flirt_version_mismatch] reported=%d supplied=%u\n",
				ver, (unsigned)blob[6]);
			std::abort();
		}
	}

	// Secondary route: drive the same bytes through the core FLIRT analysis
	// entry so flirt_parse (another r_buf_read caller) runs on the header.
	RCore *r = NULL;
	try {
		r = r_core_new();
		if (r) {
			r_core_cmdf(r, "o malloc://%d", (int)total);
			r_io_write_at(r->io, 0, blob, total);
			// "zF" / "zfs" family loads a FLIRT signature from the current
			// file; use the generic analysis command to walk the FLIRT path.
			r_core_cmd0(r, "zfs");
			r_core_free(r);
			r = NULL;
		}
	} catch (...) {
		if (r) {
			r_core_free(r);
		}
		free(blob);
		return 0;
	}

	free(blob);
	return 0;
}