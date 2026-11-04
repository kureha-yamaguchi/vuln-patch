#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!data || size == 0) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: a malloc:// IO
	// descriptor of exactly `size` bytes, filled verbatim with the input.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, (int)size);

	// New route: instead of going through the "oba" command dispatcher,
	// drive the RBin loader directly on the current IO descriptor.
	int fd = r_io_fd_get_current (r->io);
	RIODesc *desc = r_io_desc_get (r->io, fd);
	bool loaded = false;
	if (desc) {
		loaded = r_bin_load_io (r->bin, desc->fd, 0, 0, 0, 0, NULL);
	}

	if (loaded) {
		// Re-run r_bin_object_set_items (and thus every plugin's
		// sections()/symbols()/... callbacks) on the already-parsed object
		// through the rebase path, with a base address derived from input.
		ut64 baddr = 0;
		if (size >= 8) {
			memcpy (&baddr, data + size - 8, sizeof (baddr));
			baddr &= 0xfffffffffff000ULL;
		} else {
			baddr = 0x400000;
		}
		r_core_bin_rebase (r, baddr);

		// Query the (re)populated items through string-returning commands.
		char *s = r_core_cmd_str (r, "iSj");
		free (s);
		s = r_core_cmd_str (r, "iij");
		free (s);

		// Rebase back to 0 to exercise set_items once more with a
		// different baddr shift.
		r_core_bin_rebase (r, 0);
		r_core_cmd0 (r, "ia");
	}

	r_core_free (r);
	return 0;
}