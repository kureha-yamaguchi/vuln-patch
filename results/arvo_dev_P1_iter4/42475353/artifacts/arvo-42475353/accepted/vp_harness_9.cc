#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// ---- NEW ROUTE: drive the same bytes through r_bin_open (public entry
	// point into r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
	// -> load_buffer -> Pe32_r_bin_pe_new_buf -> bin_pe_init ->
	// bin_pe_get_certificate), which no accepted harness calls. We open the
	// malloc:// URI directly as an IO file, then invoke r_bin_open so the raw
	// buffer size is whatever we supply (bypassing the generic 'oba' path). ----
	{
		char uri[128];
		snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)size);
		RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
		if (desc) {
			r_io_desc_write(desc, data, (int)size);
			r_io_use_fd(core->io, desc->fd);

			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
			// Use the full public r_bin_open entry (uncovered): this takes the
			// r_bin_open_io path with sz left to the library to clamp, feeding
			// the raw PE buffer into the PE32 plugin's certificate parser.
			r_bin_open(core->bin, uri, &opt);
		}
	}

	// ---- ANCHOR: reproduce the reference harness's exact byte-to-API mapping
	// so the recorded PoC still drives the known site through the generic path,
	// guaranteeing the seed remains valid for THIS harness. ----
	r_core_cmdf(core, "o malloc://%u", (unsigned)size);
	r_io_write_at(core->io, 0, data, size);
	r_core_cmd0(core, "oba 0");

	r_core_free(core);
	return 0;
}