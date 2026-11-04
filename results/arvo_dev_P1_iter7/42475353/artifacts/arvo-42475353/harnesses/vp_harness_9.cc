#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: drive the fuzz bytes into the WASM bin plugin's check_bytes_buf and its
// subsequent section parsing, which are callers of r_buf_read — the same
// unhardened callee that underflows in the PE certificate path.
//
// Route NOT taken by any accepted harness:
//   - we build a real WASM container (\0asm magic + version) in the harness so
//     the library takes the wasm plugin branch,
//   - we force pluginname="wasm" via r_bin_open (a public entry point not yet
//     exercised), rather than the generic "oba"/"ia" command route,
//   - the fuzzer owns the section id/size LEB varints that become r_buf_read
//     lengths.
//
// We also add an oracle: r_buf_read must never return a value greater than the
// requested length for a freshly-constructed in-memory buffer; any correct
// implementation reads at most `len` bytes.

static RCore *g_core = NULL;

static void ensure_core() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_core();
	if (!g_core) {
		return 0;
	}

	// --- Oracle on the raw callee: r_buf_read must not over-read. ---
	// Build an in-memory RBuffer directly from the fuzz bytes and ask for a
	// read; any correct r_buf_read returns <= requested len.
	{
		RBuffer *rb = r_buf_new_with_bytes (data, (ut64)size);
		if (rb) {
			ut8 tmp[64];
			size_t want = sizeof (tmp);
			int got = r_buf_read (rb, tmp, want);
			if (got > (int)want) {
				fprintf (stderr,
					"[oracle:rbuf_overread] r_buf_read returned %d for len %zu\n",
					got, want);
				r_buf_free (rb);
				std::abort ();
			}
			r_buf_free (rb);
		}
	}

	// --- Build a WASM container around the fuzz payload. ---
	// WASM header: magic "\0asm" + version (4 bytes LE = 1).
	// Everything after the header is section bytes: section id (1 byte) then a
	// ULEB128 size, then contents. We hand the fuzzer control of the section
	// id/size/contents by splicing its bytes straight after the header, so the
	// mutated LEB-encoded section sizes become r_buf_read lengths during
	// wasm section parsing.
	static const unsigned char wasm_hdr[8] = {
		0x00, 0x61, 0x73, 0x6d, // "\0asm"
		0x01, 0x00, 0x00, 0x00  // version 1
	};

	size_t total = sizeof (wasm_hdr) + size;
	unsigned char *buf = (unsigned char *) malloc (total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy (buf, wasm_hdr, sizeof (wasm_hdr));
	if (size) {
		memcpy (buf + sizeof (wasm_hdr), data, size);
	}

	// Open an in-memory file sized to our crafted WASM blob and write it.
	r_core_cmdf (g_core, "o malloc://%zu", total);
	r_io_write_at (g_core->io, 0, buf, (int)total);

	// Force the wasm bin plugin and drive the parse through a public entry
	// point (r_bin_open) that no accepted harness uses. This runs
	// check_bytes_buf and the wasm section parsing (both r_buf_read callers).
	RBinOptions opt;
	memset (&opt, 0, sizeof (opt));
	r_bin_options_init (&opt, 0, 0, 0, g_core->bin->rawstr);
	opt.pluginname = "wasm";
	r_bin_open (g_core->bin, "malloc://wasm", &opt);

	// Also exercise the generic bin-from-io route over the same bytes so the
	// wasm check runs through cmd_open_bin -> r_bin_open_io as well.
	r_core_cmd0 (g_core, "oba 0");

	free (buf);
	return 0;
}