#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

// H3: drive r_buf_read via the FLIRT signature parsing path, a completely
// different route into the unfixed r_buf_read family than the PE certificate
// path the recorded PoC exercises. flirt_parse / parse_*_header are the
// static callers of r_buf_read that trust header-derived sizes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// --- Route A: feed the raw bytes into the FLIRT loader ---------------
	// Build an IDASGN container in-harness so the parser takes the FLIRT
	// branch straight away, then splice the fuzz bytes into the fields that
	// become read-lengths. The FLIRT magic is "IDASGN" followed by a
	// version byte that selects the header variant (v5..v10), each of which
	// has its own parse_*_header -> r_buf_read chain.
	//
	// We give libFuzzer full control of the version selector and the
	// header fields (the bytes that ultimately reach r_buf_read's len),
	// without clamping them to "safe" values.
	{
		// Carve the version selector from the fuzz input so mutation can
		// walk every parse_*_header variant.
		ut8 version = (ut8)(5 + (data[6] % 6)); // 5..10

		// Assemble: "IDASGN" + version + remaining fuzz bytes as the header
		// body. This keeps the PoC-style "bytes-in, no re-encode" mapping
		// for the payload portion while planting the magic that routes us
		// into flirt_parse.
		size_t body_len = size; // keep full payload after the magic
		size_t sig_len = 6 /*magic*/ + 1 /*version*/ + body_len;
		ut8 *sig = (ut8 *)malloc(sig_len);
		if (sig) {
			memcpy(sig, "IDASGN", 6);
			sig[6] = version;
			memcpy(sig + 7, data, body_len);

			// Put the crafted signature into an in-memory file and apply
			// it through the public signature subsystem. "zos" loads a
			// signature file; the FLIRT auto-detection inside the loader
			// reaches flirt_parse -> parse_*_header -> r_buf_read.
			char uri[64];
			snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)sig_len);
			if (r_core_cmdf(core, "o %s", uri) >= 0) {
				r_io_write_at(core->io, 0, sig, sig_len);
				// Signature-load / apply commands drive the FLIRT path.
				r_core_cmd0(core, "zfd");   // dump/parse flirt from current file
				r_core_cmd0(core, "zos .");
				r_core_cmd0(core, "za F .");
			}
			free(sig);
		}
	}

	// --- Route B: anchor-compatible path ---------------------------------
	// Also drive the ORIGINAL bytes-to-API mapping (malloc:// + oba) so the
	// recorded PoC still flows into the bin-load path. This keeps the seed
	// valid while the FLIRT route above explores the sibling r_buf_read
	// callers. On the fixed build both routes run to completion.
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);
		if (r_core_cmdf(core, "o %s", uri) >= 0) {
			r_io_write_at(core->io, 0, data, size);
			r_core_cmd0(core, "oba 0");
			// Exercise the FLIRT-apply over this freshly loaded buffer too,
			// so mutated PE/ELF-looking inputs can also be interpreted as
			// signatures and reach the same r_buf_read callers.
			r_core_cmd0(core, "zfd");
		}
	}

	r_core_free(core);
	return 0;
}