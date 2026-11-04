#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: drive the WebAssembly plugin's check_bytes_buf -> r_buf_read path, and
// also take a NEW ROUTE into r_bin_open_io via r_bin_open (not the 'ob' command).
//
// Anchor: keep the reference harness's byte-to-API mapping intact so the recorded
// PoC still reaches the PE certificate crash site through the generic load path.
// Explore: before the anchored load, construct an in-memory WASM container
// ('\0asm' + version + fuzzer-owned section id/size LEB fields) and feed it through
// r_bin_open, a public entry point no accepted harness calls, which lands in
// r_bin_open_io -> ... -> the wasm plugin's check_bytes_buf (r_buf_read) and the
// subsequent size-driven section reads.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// ---- EXPLORATION: WASM route into r_bin_open -> r_bin_open_io ----
	// Build a minimal WASM container in memory. Magic + version are fixed so the
	// wasm plugin's check_bytes_buf accepts it; the remaining bytes (section id +
	// LEB size) are owned by the fuzzer and become read lengths in the parser.
	{
		size_t wlen = 8 + size; // magic(4) + version(4) + fuzzer payload
		uint8_t *wbuf = (uint8_t *)malloc(wlen ? wlen : 1);
		if (wbuf) {
			// R_BIN_WASM_MAGIC_BYTES == "\0asm"
			wbuf[0] = 0x00;
			wbuf[1] = 0x61; // 'a'
			wbuf[2] = 0x73; // 's'
			wbuf[3] = 0x6d; // 'm'
			// version = 1
			wbuf[4] = 0x01;
			wbuf[5] = 0x00;
			wbuf[6] = 0x00;
			wbuf[7] = 0x00;
			if (size) {
				memcpy(wbuf + 8, data, size);
			}

			char *uri = r_str_newf("malloc://%zu", wlen);
			if (uri) {
				RBinOptions opt;
				memset(&opt, 0, sizeof(opt));
				RIODesc *desc = r_io_open_nomap(r->io, uri, R_PERM_RW, 0644);
				if (desc) {
					r_io_desc_write(desc, wbuf, (int)wlen);
					r_io_use_fd(r->io, desc->fd);
					r_bin_options_init(&opt, desc->fd, 0, 0, r->bin->rawstr);
					// NEW ROUTE: r_bin_open -> r_bin_open_io (not via 'ob' cmd)
					r_bin_open(r->bin, uri, &opt);
				}
				free(uri);
			}
			free(wbuf);
		}
	}

	// ---- ANCHOR: reproduce the reference harness byte-to-API mapping exactly ----
	// This keeps the recorded PoC valid as a seed and drives the PE certificate
	// crash site through the generic file-load path.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}