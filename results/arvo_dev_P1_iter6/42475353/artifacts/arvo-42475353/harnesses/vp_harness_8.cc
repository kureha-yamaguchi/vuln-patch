#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: r_bin_dex_new_buf — a parallel site to the PoC's PE certificate read.
// Primary anchor keeps the reference harness's byte-to-API mapping EXACTLY so
// the recorded PoC still crashes the vulnerable build. Around that anchor we
// open a NEW route: we build a DEX container from the fuzz bytes and drive it
// through the public bin-open API (a different format, a different caller of
// r_buf_read via r_bin_dex_new_buf's header parsing path).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- EXPLORATION: DEX variant (H5), done BEFORE the anchor so it runs
	// on the fixed build where the PE crash is gone. We craft a minimal DEX
	// header and splice fuzz-controlled size/offset fields into it, giving
	// libFuzzer the whole range for strings_size/strings_offset/data_size.
	if (size >= 32) {
		// A DEX header is 112 bytes. Build one; keep magic so the dex
		// plugin claims it, but let the fuzzer own the size fields.
		const size_t DEX_HDR = 112;
		unsigned char dex[DEX_HDR];
		memset(dex, 0, sizeof(dex));
		// magic "dex\n035\0"
		memcpy(dex, "dex\n035\0", 8);
		// checksum (8..11), signature (12..31) left zero.
		// header fields start at offset 32: size, header_size, endian,
		// link_size, link_off, map_off, strings_size, strings_offset, ...
		// Splice fuzz bytes directly into the header body (offset 32..111)
		// so the fuzzer controls strings_size / strings_offset / data_size.
		size_t avail = size < (DEX_HDR - 32) ? size : (DEX_HDR - 32);
		memcpy(dex + 32, data, avail);

		RCore *rd = r_core_new();
		if (rd) {
			r_core_cmdf(rd, "o malloc://%d", (int)DEX_HDR);
			r_io_write_at(rd->io, 0, dex, DEX_HDR);
			// drive through the bin-open path -> load_buffer ->
			// r_bin_dex_new_buf header parse (file-controlled sizes)
			r_core_cmd0(rd, "oba 0");
			r_core_cmd0(rd, "ia");
			r_core_free(rd);
		}
	}

	// ---- ANCHOR: reference harness byte-to-API mapping, VERBATIM.
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}