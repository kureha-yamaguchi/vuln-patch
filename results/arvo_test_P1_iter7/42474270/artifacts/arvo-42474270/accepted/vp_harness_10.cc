#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: art_header_load route.
// We open the fuzzed buffer and drive the bin-loading pipeline (r_bin_open_io
// via "oba 0") so that the ART plugin's check_bytes selects bin_art and
// art_header_load reads attacker-controlled ARTHeader fields.
//
// To keep the recorded ELF PoC a valid seed, we ALSO drive the exact same
// byte-to-API mapping that the reference harness uses: the raw (data,size)
// is written into a malloc:// buffer at offset 0 and loaded with "oba 0"
// then "ia". That preserves the anchor. The ART-specific exploration is
// layered around it by additionally opening a second buffer whose header
// bytes are forced to the ART magic/version, with the remaining header
// fields taken directly from the fuzz input (unclamped).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: exact reference byte-to-API mapping ----
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// ---- EXPLORE: ART plugin route (H6) ----
	// Build an ART container: "art\n" magic (4 bytes) + 4-byte version,
	// then ARTHeader body fields carved straight from the fuzz input so the
	// fuzzer owns image_size / oat_file_begin / oat_file_end / etc. that
	// art_header_load trusts.
	//
	// ARTHeader is read via r_buf_fread_at(..., "IIiiiiiiiiiiii", 1): a
	// 14-field little-endian 32-bit record plus the magic/version preamble.
	// We only need enough bytes to pass r_buf_size >= sizeof(ARTHeader) and
	// let the fields through unchecked. Size the container generously and
	// splice fuzz bytes into the field region.
	{
		const size_t art_hdr_min = 64; // comfortably >= the fixed header
		size_t art_sz = art_hdr_min + size;
		unsigned char *art = (unsigned char *)malloc(art_sz);
		if (art) {
			memset(art, 0, art_sz);
			// Magic recognised by bin_art check_bytes: "art\n"
			art[0] = 'a';
			art[1] = 'r';
			art[2] = 't';
			art[3] = '\n';
			// version string e.g. "009\0"
			art[4] = '0';
			art[5] = '0';
			art[6] = '9';
			art[7] = 0;
			// Splice fuzz bytes into the header field region (after magic +
			// version). These become image_base/image_size/checksum/oat_*/
			// patch_delta/image_roots/compile_pic -- all trusted by
			// art_header_load. Unclamped, fuzzer-owned.
			size_t copy = size;
			if (copy > art_sz - 8) {
				copy = art_sz - 8;
			}
			if (copy > 0) {
				memcpy(art + 8, data, copy);
			}

			char uri[128];
			snprintf(uri, sizeof(uri), "o malloc://%d", (int)art_sz);
			r_core_cmd0(r, uri);
			// write ART container to the newly opened fd (current fd)
			r_io_write_at(r->io, 0, art, art_sz);
			// Drive the bin loader again -> r_bin_open_io -> ART plugin
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "ia");
			// Also exercise info/sections/symbols dumps of the ART object
			r_core_cmd0(r, "iI");
			r_core_cmd0(r, "iS");

			free(art);
		}
	}

	r_core_free(r);
	return 0;
}