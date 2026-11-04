#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: consume_r (WASM binary) — reach r_buf_read via the WASM parsing path.
//
// Root cause under study: a caller computes a read length/offset from a
// file-controlled field and passes it to r_buf_read without a lower-bound
// check. consume_r() does exactly that: it reads a fixed 16 bytes into a
// 16-byte buffer, then uses `buf + max + 1` where `max` is file-controlled.
//
// Route: open the fuzz bytes as a WASM module via r_bin_open_io (reached by
// the "oba 0" command path, exactly as the reference harness drives it), so
// that the WASM plugin parses crafted sections and calls consume_r with a
// file-controlled `max`. We build the '\0asm' + version 0x01000000 container
// IN THE HARNESS and splice the fuzz bytes into the section body, so the
// fuzzer starts inside the WASM dialect. We ALSO keep the reference harness's
// exact byte-to-API mapping for the raw PoC on a second core, so the recorded
// PoC still reproduces its own crash through the anchored path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- Route 1: anchor — feed (data,size) to the API exactly like the
	// reference harness, so the recorded PoC still drives the same path. ----
	{
		RCore *r = r_core_new();
		if (r) {
			r_core_cmdf(r, "o malloc://%d", (int)size);
			r_io_write_at(r->io, 0, data, size);
			r_core_cmd0(r, "oba 0");
			r_core_cmd0(r, "ia");
			r_core_free(r);
		}
	}

	// ---- Route 2: WASM container carrying the fuzz bytes as section body,
	// driving consume_r with a file-controlled `max`. New route into the
	// same r_buf_read root cause. ----
	{
		// Build: magic "\0asm" + version 0x01000000 + fuzzed section bytes.
		// 8 header bytes + payload.
		size_t cap = 8 + size;
		ut8 *wasm = (ut8 *)malloc(cap ? cap : 1);
		if (wasm) {
			// magic
			wasm[0] = 0x00;
			wasm[1] = 0x61; // 'a'
			wasm[2] = 0x73; // 's'
			wasm[3] = 0x6d; // 'm'
			// version 1 (little-endian 0x00000001)
			wasm[4] = 0x01;
			wasm[5] = 0x00;
			wasm[6] = 0x00;
			wasm[7] = 0x00;
			if (size) {
				memcpy(wasm + 8, data, size);
			}

			RCore *r = r_core_new();
			if (r) {
				r_core_cmdf(r, "o malloc://%d", (int)cap);
				r_io_write_at(r->io, 0, wasm, cap);
				// Force the WASM plugin so the section/consume_r path runs.
				r_core_cmd0(r, "oba 0 wasm");
				// Also try generic detection in case the forced name differs.
				r_core_cmd0(r, "oba 0");
				// Exercise bin info/sections which walk the parsed WASM state.
				r_core_cmd0(r, "ia");
				r_core_cmd0(r, "iS");
				r_core_free(r);
			}
			free(wasm);
		}
	}

	return 0;
}