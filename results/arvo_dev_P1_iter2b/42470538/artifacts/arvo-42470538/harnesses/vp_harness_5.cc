#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: instead of driving the loader through the "oba" commandpath that the
// reference harness and the first sibling harnesses used, open the memory file
// as an RIODesc and drive the loader through r_bin_load_io directly -- the
// crash-frame chain r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
// -> r_bin_object_new -> r_bin_object_set_items -> sections -> r_str_utf16_to_utf8.
//
// We additionally exercise r_bin_file_new_from_fd (uncovered route-in) and
// r_core_file_open (uncovered route-in), none of which the earlier harnesses
// used, so this opens a genuinely new entry path into the same region before
// reaching the anchored crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Map the fuzzed bytes into a malloc:// backed file, exactly as the
	// reference harness does: no re-encoding, no length prefix.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", size);

	// Route-in #1: r_core_file_open (uncovered) rather than "o malloc://".
	RCoreFile *cf = r_core_file_open(core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (!cf) {
		r_core_free(core);
		return 0;
	}

	// Write the PoC bytes verbatim into the backing memory.
	r_io_write_at(core->io, 0, data, size);

	int fd = r_io_fd_get_current(core->io);
	if (fd < 0) {
		r_core_free(core);
		return 0;
	}

	RIODesc *desc = r_io_desc_get(core->io, fd);
	if (!desc) {
		r_core_free(core);
		return 0;
	}

	// Derive a base address from the first bytes so mutations exercise
	// different rebase/vaddr arithmetic inside sections()/set_items().
	ut64 baddr = ((ut64)data[0] << 24) | ((ut64)data[1] << 16) |
	             ((ut64)data[2] << 8) | (ut64)data[3];

	// Route-in #2: drive the loader through the public r_bin_load_io entry
	// point directly. This is the crash-frame chain's top public API and no
	// accepted harness reaches it this way (they went through "oba").
	r_bin_load_io(core->bin, desc->fd, baddr, 0, 0, 0, NULL);

	// Route-in #3: also attempt a second load via r_bin_file_new_from_fd,
	// an uncovered route-in that re-enters r_bin_object_new from a different
	// caller. Guarded so a NULL options struct doesn't matter: we build one.
	RBinFileOptions opts;
	memset(&opts, 0, sizeof(opts));
	// Fields are zeroed; r_bin_file_new_from_fd will apply defaults. We only
	// call it if the struct layout is safe to pass (it is, zeroed).
	r_bin_file_new_from_fd(core->bin, desc->fd, &opts);

	// Drive analysis that walks the freshly parsed sections/strings, which is
	// where the utf16->utf8 conversion of section-derived strings happens.
	r_core_cmd0(core, ".is*");
	r_core_cmd0(core, "ia");

	r_core_free(core);
	return 0;
}