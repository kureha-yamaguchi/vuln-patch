#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: consume_r (WASM). Root cause mirror: a caller computing a read
// length/offset from file-controlled bounds and handing it to r_buf_read
// without validating that the derived value stays inside the small
// fixed-size buffer. consume_r reads a fixed 16 bytes then dereferences
// buf + max + 1 where `max` is file-derived; the same class of
// trust-the-file-length-feeds-r_buf_read assumption as bin_pe_get_certificate.
//
// Route: build a '\0asm' WASM container in-harness, splice the fuzzer bytes
// into the section id/length/body fields so bin_wasm parsing drives
// consume_r with attacker-controlled bounds, then open it via r_bin_open ->
// r_bin_open_io -> ... (a public entry point NOT used by the accepted set).

static RCore *g_core = NULL;

static void ensure_init() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();
	if (!g_core) {
		return 0;
	}
	if (size < 1) {
		return 0;
	}

	// Build a WASM container: magic + version, then splice fuzz bytes into
	// the section stream. The fuzzer owns the section id / LEB length / body,
	// which are exactly the file-controlled fields consume_r derives `max`
	// and read offsets from.
	size_t cap = size + 16;
	ut8 *buf = (ut8 *)malloc(cap);
	if (!buf) {
		return 0;
	}
	size_t n = 0;
	// '\0asm'
	buf[n++] = 0x00;
	buf[n++] = 0x61;
	buf[n++] = 0x73;
	buf[n++] = 0x6d;
	// version 0x01000000 (little-endian 1)
	buf[n++] = 0x01;
	buf[n++] = 0x00;
	buf[n++] = 0x00;
	buf[n++] = 0x00;
	// append the raw fuzz bytes as the section stream; mutations of the PoC
	// will explore section ids, LEB lengths and body contents that drive
	// consume_r's file-controlled bounds without any clamping here.
	memcpy(buf + n, data, size);
	n += size;

	// Hand the crafted container to the IO/bin pipeline. Use malloc:// so the
	// library owns an in-memory buffer; write our bytes; then force the WASM
	// plugin and load via r_bin_open (a public route-in not in the accepted
	// set) so the detection + parse path runs consume_r.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", n);

	RIODesc *desc = r_io_open(g_core->io, uri, R_PERM_RW, 0);
	if (!desc) {
		free(buf);
		return 0;
	}
	r_io_write_at(g_core->io, 0, buf, n);

	RBinOptions opt;
	r_bin_options_init(&opt, desc->fd, 0, 0, g_core->bin->rawstr);
	// Nudge toward the WASM plugin explicitly; if detection prefers another
	// format the library will still route through r_bin_open -> r_bin_open_io.
	opt.pluginname = (char *)"wasm";

	// Public entry point not exercised by the accepted harnesses.
	r_bin_open(g_core->bin, uri, &opt);

	// Also drive the generic analysis/listing commands so parsing fully runs.
	r_core_cmd0(g_core, "ib");
	r_core_cmd0(g_core, "is");

	r_io_desc_close(desc);
	free(buf);
	return 0;
}