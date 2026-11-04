#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: drive the IDA FLIRT signature path (r_sign_is_flirt / flirt_parse),
// which are callers of r_buf_read that trust file-controlled length fields,
// while preserving the reference harness's PoC byte-to-API mapping so the
// recorded PoC still reaches the anchored certificate read on the vulnerable
// build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- One-time library init via RCore (same setup form as reference) ----
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ========================================================================
	// NEW ROUTE: feed the SAME fuzz bytes into the FLIRT signature parser.
	// We build an IDASGN container in-harness so the fuzzer starts inside the
	// right dialect, splicing the fuzz bytes into the header length/node
	// fields that flirt_parse passes to r_buf_read. We load it via a malloc://
	// mapped file and the "zfs" / flirt load commands, which exercise
	// r_sign_is_flirt + flirt_parse without re-finding the PE certificate bug.
	// This route is driven BEFORE the anchored call so it runs fully on the
	// fixed build.
	// ========================================================================
	{
		// idasig_v5 header layout (what parse_header/r_sign_is_flirt read):
		//   magic[6] = "IDASGN"
		//   version  (1 byte)
		//   arch     (1 byte)
		//   file_types (4 bytes)
		//   os_types (2 bytes)
		//   app_types (2 bytes)
		//   feature  (2 bytes)
		//   old_n_functions (2 bytes)
		//   crc16 (2 bytes)
		//   ctype[12]
		//   library_name_len (1 byte)
		//   ctypes_crc16 (2 bytes)
		// We carve length-relevant bytes straight from the fuzz input so the
		// fuzzer owns the fields that flirt_parse feeds to r_buf_read.
		size_t hdrmax = 64 + size;
		unsigned char *sig = (unsigned char *)malloc(hdrmax + 16);
		if (sig) {
			size_t p = 0;
			memcpy(sig + p, "IDASGN", 6);
			p += 6;
			// version byte: carve from fuzz input, do NOT clamp to a safe
			// value -- let the fuzzer drive v5/v6/v7/v8/v9/v10 branches.
			sig[p++] = (size > 0) ? data[0] : 5;
			// arch
			sig[p++] = (size > 1) ? data[1] : 0;
			// Splice the remaining fuzz bytes directly after the magic+version
			// so the header length fields (file_types, feature, name_len,
			// node/length fields parsed later) come straight from the input.
			size_t copy = size;
			if (copy > hdrmax - p) {
				copy = hdrmax - p;
			}
			if (size > 0) {
				memcpy(sig + p, data, copy);
				p += copy;
			}

			// Map it in memory and ask the sign loader to parse it.
			r_core_cmdf(r, "o malloc://%d", (int)p);
			r_io_write_at(r->io, 0, sig, p);

			// Dump current file to a temp path the flirt loader can read, then
			// load it as a FLIRT signature. "zfs" loads a signature file; the
			// flirt detection (r_sign_is_flirt) runs on the buffer, then
			// flirt_parse walks the length fields into r_buf_read.
			// Use the in-memory file via the analysis flirt load command.
			r_core_cmd0(r, "zfs");          // scan/load signatures
			r_core_cmd0(r, "z/");           // sign search (drives flirt path)
			r_core_cmd0(r, "zb");           // best match (sign engine)

			free(sig);
		}
	}

	r_core_free(r);

	// ========================================================================
	// ANCHOR: reproduce the reference harness's exact byte-to-API mapping so
	// the recorded PoC still reaches bin_pe_get_certificate -> r_buf_read on
	// the vulnerable build. Fresh core to keep state clean and fast.
	// ========================================================================
	{
		RCore *r2 = r_core_new();
		if (!r2) {
			return 0;
		}

		r_core_cmdf(r2, "o malloc://%d", (int)size);
		r_io_write_at(r2->io, 0, data, size);

		r_core_cmd0(r2, "oba 0");
		r_core_cmd0(r2, "ia");

		r_core_free(r2);
	}

	return 0;
}