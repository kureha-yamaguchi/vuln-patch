#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: drive fuzz bytes into r_buf_read through the FLIRT (IDASGN) parser,
// a direct caller of r_buf_read, independent of the PE path. We build an
// IDASGN container in-memory and splice the fuzz bytes into the header
// fields that feed read lengths, then invoke the public flirt detection /
// loader path. We also keep the reference harness's byte-to-API mapping so
// the recorded PoC still reaches the PE certificate path on the PE route.

extern "C" {
// Public FLIRT detection entry: takes an RBuffer, parses header fields with
// r_buf_read. Declared in r_anal.h (included via r_core.h).
R_API int r_sign_is_flirt(RBuffer *buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- NEW ROUTE: FLIRT / IDASGN path into r_buf_read ----
	// Build a FLIRT signature container: 'IDASGN' magic + version byte,
	// then splice the fuzz bytes directly after as the rest of the header.
	// idasig_v5_t header begins with magic[6], then version, then arch,
	// file_types, os_types, app_types, feature_flags, old_n_functions,
	// crc16, ctype[12], library_name_len, ... — all read via r_buf_read.
	// We give libFuzzer full control over every field past the magic so the
	// read-length arithmetic (e.g. library name / tree node counts) can be
	// driven to underflow/overflow into r_buf_read's len argument.
	{
		const char magic[6] = {'I','D','A','S','G','N'};
		// Allocate magic + fuzz payload. The version byte is the first
		// fuzz byte so the fuzzer owns it (controls which parse_* branch).
		size_t total = sizeof(magic) + size;
		ut8 *flirt = (ut8 *)malloc(total ? total : 1);
		if (flirt) {
			memcpy(flirt, magic, sizeof(magic));
			if (size) {
				memcpy(flirt + sizeof(magic), data, size);
			}
			RBuffer *b = r_buf_new_with_bytes(flirt, (ut64)total);
			if (b) {
				// Direct call into the FLIRT detector: r_buf_read on
				// header fields. Variant of the root cause: file-stated
				// sizes/counts passed to r_buf_read without the callee
				// validating a non-negative len.
				int v = r_sign_is_flirt(b);
				(void)v;
				r_buf_free(b);
			}
			free(flirt);
		}
	}

	// Also exercise the flirt loader via a real buffer whose header fields
	// are taken straight from the fuzz bytes (no magic forcing) so mutation
	// can land arbitrary version/length combinations too.
	{
		RBuffer *b2 = r_buf_new_with_bytes(data, (ut64)size);
		if (b2) {
			int v2 = r_sign_is_flirt(b2);
			(void)v2;
			r_buf_free(b2);
		}
	}

	// ---- ANCHOR: keep the reference harness's byte-to-API mapping so the
	// recorded PoC still drives the PE certificate route into r_buf_read.
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// Extra route into the region: drive the same loaded bytes through the
	// zignature/flirt command surface (anal flirt loader), a different
	// public entry path that funnels into the FLIRT parser.
	r_core_cmd0(r, "zfd");

	r_core_free(r);
	return 0;
}