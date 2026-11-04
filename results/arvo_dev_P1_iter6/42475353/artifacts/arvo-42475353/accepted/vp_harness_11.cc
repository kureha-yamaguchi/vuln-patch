#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5 route: drive the PoC bytes through the exact reference mapping first
// (malloc://, write_at, oba 0, ia) so the anchored PE certificate crash is
// reached the same way the reference harness reaches it; then EXPLORE a new
// route into the same r_buf_read region by also loading the same bytes as a
// DEX container built in-harness, exercising r_bin_dex_new_buf's
// file-controlled size fields (strings_size/strings_offset/data_size), a
// parallel caller of r_buf_read not touched by any accepted harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: reproduce the reference harness byte-to-API mapping exactly ----
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int)size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	// ---- EXPLORE: new route via a DEX container built in-harness ----
	// Build a 112-byte DEX header with crafted, fuzzer-owned size/offset
	// fields spliced from the input, then open it through the public API so
	// load_buffer -> r_bin_dex_new_buf parses the header with file-controlled
	// sizes feeding r_buf_read. Give the fuzzer the whole range of the
	// controlling fields (no clamping).
	{
		const size_t DEX_HDR = 112;
		// total container = header + payload from the fuzz bytes
		size_t payload = size;
		size_t total = DEX_HDR + payload;
		ut8 *dex = (ut8 *)calloc (1, total ? total : 1);
		if (dex) {
			// magic "dex\n035\0"
			dex[0] = 'd'; dex[1] = 'e'; dex[2] = 'x'; dex[3] = '\n';
			dex[4] = '0'; dex[5] = '3'; dex[6] = '5'; dex[7] = 0;

			// Fill the rest of the header from fuzz bytes so size/offset
			// fields (at known DEX header offsets) are attacker-controlled.
			// Header layout after 8-byte magic:
			//   checksum[4] signature[20] size[4] header_size[4] endian[4]
			//   link_size[4] link_off[4] map_off[4]
			//   strings_size[4] strings_off[4] types_size[4] types_off[4]
			//   proto_size[4] proto_off[4] fields_size[4] fields_off[4]
			//   method_size[4] method_off[4] class_size[4] class_off[4]
			//   data_size[4] data_off[4]
			// Copy as many fuzz bytes as possible into the header region
			// (offset 8..112) so the fuzzer directly controls these fields.
			size_t hdr_fill = DEX_HDR - 8;
			size_t ncopy = payload < hdr_fill ? payload : hdr_fill;
			if (ncopy) {
				memcpy (dex + 8, data, ncopy);
			}
			// Append the remaining fuzz bytes after the header as body data
			if (payload) {
				memcpy (dex + DEX_HDR, data, payload);
			}

			RCore *r2 = r_core_new ();
			if (r2) {
				r_core_cmdf (r2, "o malloc://%d", (int)total);
				r_io_write_at (r2->io, 0, dex, total);
				// force the dex plugin path explicitly
				r_core_cmd0 (r2, "oba 0 dex");
				// also try generic bin attach in case plugin name is ignored
				r_core_cmd0 (r2, "oba 0");
				r_core_cmd0 (r2, "ia");
				r_core_free (r2);
			}
			free (dex);
		}
	}

	return 0;
}