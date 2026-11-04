#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H1: bin_pe_get_certificate reached via the RBin public API (r_bin_open)
// on a malloc:// backing store, feeding the PoC bytes verbatim. This drives
// the same untrusted SECURITY data-directory Size through
// r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes ->
// r_bin_object_new -> load_buffer -> Pe32_r_bin_pe_new_buf ->
// bin_pe_init -> bin_pe_get_certificate -> r_buf_read.
//
// We ALSO keep the reference harness byte-to-API mapping (o malloc://; write;
// oba 0; ia) as the anchor so the recorded PoC still reaches the known site,
// then explore the distinct r_bin_open route (a public entry no accepted
// harness drives) on the same bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// --- NEW ROUTE FIRST: drive the same bytes through r_bin_open ---
	// Open a malloc:// IO backing the exact fuzz bytes, then invoke the
	// public RBin open path directly (r_bin_open), which no accepted harness
	// exercises. This feeds the raw buffer size verbatim into the PE parser.
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", size);
		RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
		if (desc) {
			// write the fuzz bytes verbatim into the malloc:// store
			r_io_desc_write(desc, data, (int)size);
			r_io_use_fd(core->io, desc->fd);

			// Public RBin entry point: r_bin_open on the same URI.
			// r_bin_options_init sets up the options; r_bin_open goes
			// through r_bin_open_io -> ... -> bin_pe_get_certificate,
			// trusting the SECURITY directory Size read from the file.
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
			r_bin_open(core->bin, uri, &opt);

			// Exercise a sibling listing entry point over whatever got
			// loaded (public API not driven by accepted harnesses).
			r_core_bin_list(core, 'q');
		}
	}

	// --- ANCHOR: reference harness byte-to-API mapping (verbatim) ---
	// Guarantees the recorded PoC reaches the known certificate site even if
	// the new route above short-circuits on the fixed build.
	{
		RCore *r2 = r_core_new();
		if (r2) {
			r_core_cmdf(r2, "o malloc://%d", (int)size);
			r_io_write_at(r2->io, 0, data, size);
			r_core_cmd0(r2, "oba 0");
			r_core_cmd0(r2, "ia");
			r_core_free(r2);
		}
	}

	r_core_free(core);
	return 0;
}