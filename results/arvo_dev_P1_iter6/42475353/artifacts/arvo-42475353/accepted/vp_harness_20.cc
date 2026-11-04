#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: consume_r (WASM binary) — another caller of r_buf_read that computes a
// read length / offset (buf + max + 1) from file-controlled bounds.
//
// Route-in:  We build a WASM container in the harness ('\0asm' magic + version
// 0x01000000) and splice fuzz bytes into the section id/length LEB fields that
// drive consume_r's `max`. We open this via the WASM-detecting bin path so
// bin_wasm's parser calls consume_r with a file-controlled `max`, reaching
// r_buf_read along a route no accepted harness takes.
//
// The MAIN input keeps the reference harness's exact byte-to-API mapping
// (o malloc://, r_io_write_at(0,data,size), oba 0) so the recorded PoC still
// anchors at the known PE certificate site. The WASM exploration is spliced
// into a SECOND in-memory file opened before the anchored call, so on the fixed
// build (where the PE crash is gone) the fuzzer explores the WASM route.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *r = g_core;

	// ---- Exploration: WASM container carved from fuzz bytes ----
	// Build a minimal WASM file whose section length/body come from the fuzz
	// input so consume_r sees a file-controlled `max`.
	{
		// 8-byte WASM header + up to `size` bytes of section payload.
		size_t wlen = 8 + size;
		ut8 *wbuf = (ut8 *) malloc (wlen);
		if (wbuf) {
			// '\0asm'
			wbuf[0] = 0x00;
			wbuf[1] = 0x61;
			wbuf[2] = 0x73;
			wbuf[3] = 0x6d;
			// version 0x01 00 00 00
			wbuf[4] = 0x01;
			wbuf[5] = 0x00;
			wbuf[6] = 0x00;
			wbuf[7] = 0x00;
			// Remainder: raw fuzz bytes become section id/length LEBs + body.
			if (size > 0) {
				memcpy (wbuf + 8, data, size);
			}

			char uri[64];
			snprintf (uri, sizeof (uri), "malloc://%zu", wlen);
			RIODesc *desc = r_io_open (r->io, uri, R_PERM_RW, 0644);
			if (desc) {
				r_io_write_at (r->io, 0, wbuf, wlen);
				// Force the WASM plugin so consume_r gets exercised even
				// though detection would normally gate on the magic.
				RBinOptions opt;
				r_bin_options_init (&opt, desc->fd, 0, 0, r->bin->rawstr);
				opt.pluginname = (char *) "wasm";
				r_bin_open_io (r->bin, &opt);
				// Also try auto-detect path (sibling route through check_bytes_buf).
				RBinOptions opt2;
				r_bin_options_init (&opt2, desc->fd, 0, 0, r->bin->rawstr);
				r_bin_open_io (r->bin, &opt2);
				r_io_desc_close (desc);
			}
			free (wbuf);
		}
	}

	// ---- Anchor: reference harness byte-to-API mapping, verbatim ----
	r_core_cmdf (r, "o malloc://%d", (int) size);
	r_io_write_at (r->io, 0, data, size);
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	// Clean up opened files/maps so state does not accumulate across inputs,
	// but keep the core alive (initialised once).
	r_core_cmd0 (r, "o--");

	return 0;
}