#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Anchor + explore for H1: bin_pe_get_certificate reached through r_bin_open_io.
//
// Byte-to-API mapping is kept identical to the reference harness for the PoC:
// the raw (data,size) bytes are placed verbatim at offset 0 of an in-memory
// buffer and parsed by the PE plugin. No length prefix, no re-encoding.
//
// NEW ROUTE: instead of driving the parse via the "oba 0" command path, we
// reach r_bin_open_io directly through the public RBin API on a fresh RIODesc,
// using r_bin_options_init + r_bin_open_io (and r_bin_reload). This exercises
// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer
// -> Pe32_r_bin_pe_new_buf -> bin_pe_init -> bin_pe_get_certificate -> r_buf_read
// through a code path no accepted harness drives.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Build an in-memory file holding the fuzz bytes verbatim.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)size);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free (core);
		return 0;
	}

	// Place the raw PoC/fuzz bytes at offset 0 — same mapping as reference.
	r_io_write_at (core->io, 0, data, size);

	// ROUTE 1: direct public RBin entry into r_bin_open_io.
	// r_bin_options_init sets fd/baseaddr/loadaddr; sz stays 0 so r_bin_open_io
	// derives it from fd_size, driving the PE loader over the whole buffer.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	opt.offset = 0;
	r_bin_open_io (core->bin, &opt);

	// ROUTE 2: reload the same fd through r_bin_reload (another r_bin_open_io
	// caller) so the PE certificate parse runs again via a different entry.
	r_bin_reload (core->bin, desc->fd, 0);

	// Keep the desc owned by io/core; let r_core_free tear everything down.
	r_core_free (core);
	return 0;
}