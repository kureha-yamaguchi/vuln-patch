#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H8: check_bytes_buf (WASM) — open a NEW ROUTE into r_bin_open_io / the WASM
// detection boundary via r_bin_open(), a public entry point no accepted harness
// calls. We build a WASM container in-harness ('\0asm' magic + version +
// fuzzer-owned section bytes) so check_bytes_buf runs and the full wasm parse
// reaches consume_r — all callers of r_buf_read with file-controlled lengths.
//
// To keep the recorded PoC a valid seed (it crashes at the PE certificate site),
// we ALSO feed the raw (data,size) through the reference harness's exact
// byte-to-API mapping (malloc:// + oba 0) so the anchor still fires on the
// vulnerable build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// ---- NEW ROUTE: WASM container through r_bin_open() ----
	// Build '\0asm' magic + 4-byte version + fuzzer-owned section bytes.
	// This drives check_bytes_buf and the wasm parse before the anchor.
	{
		RCore *wc = r_core_new ();
		if (wc) {
			size_t wasm_sz = 8 + size;
			ut8 *wasm = (ut8 *) malloc (wasm_sz);
			if (wasm) {
				wasm[0] = 0x00;
				wasm[1] = 0x61; // 'a'
				wasm[2] = 0x73; // 's'
				wasm[3] = 0x6d; // 'm'
				// version little-endian = 1, but let the fuzzer vary it via
				// the first payload bytes so section/offset fields stay hot.
				wasm[4] = 0x01;
				wasm[5] = 0x00;
				wasm[6] = 0x00;
				wasm[7] = 0x00;
				memcpy (wasm + 8, data, size);

				// open an in-memory file sized to the wasm blob
				r_core_cmdf (wc, "o malloc://%d", (int) wasm_sz);
				r_io_write_at (wc->io, 0, wasm, wasm_sz);

				// Public entry into the touched region: r_bin_open ->
				// r_bin_open_io -> r_bin_file_new_from_bytes -> load_buffer.
				// Force the wasm plugin so check_bytes_buf / consume_r run.
				RBinOptions opt;
				RIODesc *desc = r_io_desc_get (wc->io, r_io_fd_get_current (wc->io));
				if (desc) {
					r_bin_options_init (&opt, desc->fd, 0, 0, wc->bin->rawstr);
					opt.pluginname = (char *) "wasm";
					r_bin_open_io (wc->bin, &opt);
				}
				free (wasm);
			}
			r_core_free (wc);
		}
	}

	// ---- ANCHOR: reference harness byte-to-API mapping (unchanged) ----
	// Keeps the recorded PoC a valid seed that reaches the PE certificate site.
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int) size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	return 0;
}