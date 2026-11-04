#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping EXACTLY so the
	// recorded PoC still reaches bin_pe_init -> bin_pe_get_certificate /
	// the PE sub-parsers that feed r_buf_read_at -> buf_read.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// --- NEW ROUTE: drive the same bytes into r_bin_open_io through a
	// different public entry point than cmd_open_bin, before the anchored
	// path. r_bin_reload / r_bin_open are uncovered entries that funnel
	// into r_bin_open_io -> r_bin_file_new_from_bytes -> bin_pe_init,
	// exercising the PE section/import/export size-trusting sub-parsers
	// that compute read lengths reaching buf_read (H5 siblings).
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		RIODesc *desc = r_io_desc_get(r->io, fd);
		if (desc) {
			// carve a baseaddr from the fuzz bytes so the fuzzer can
			// steer the offset/size arithmetic in r_bin_open_io and the
			// PE rva/size computations without us clamping it.
			ut64 baddr = 0;
			if (size >= 8) {
				memcpy(&baddr, data, 8);
			}

			// Route A: r_bin_reload (uncovered) -> r_bin_open_io
			r_bin_reload(r->bin, desc->fd, baddr);

			// Route B: r_bin_open (uncovered) -> r_bin_open_io with a
			// fuzzer-chosen baseaddr; the same raw buffer size and PE
			// data-directory / section sizes flow unvalidated into the
			// read-length computations that terminate in buf_read.
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, baddr, 0, r->bin->rawstr);
			r_bin_open_io(r->bin, &opt);
		}
	}

	// Anchored path, identical to the reference harness. On the vulnerable
	// build this reproduces the known site; on a fixed build the new
	// routes above continue to be explored.
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// Extra PE sub-parser coverage (imports/exports/resources/sections)
	// so size fields other than the certificate Size get exercised.
	r_core_cmd0(r, "ii");
	r_core_cmd0(r, "iE");
	r_core_cmd0(r, "iS");
	r_core_cmd0(r, "ir");

	r_core_free(r);
	return 0;
}