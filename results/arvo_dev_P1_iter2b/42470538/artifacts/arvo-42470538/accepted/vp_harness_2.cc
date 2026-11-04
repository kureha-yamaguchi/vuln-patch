#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > (1 << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: load the raw
	// fuzzed bytes into an in-memory IO backing of the exact size, then
	// write them verbatim. This keeps the recorded PoC a valid seed.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Grab the current fd so we can reach the uncovered reload / rebase
	// entry points that re-enter r_bin_object_set_items / sections along
	// a call chain no accepted harness exercised.
	int fd = r_io_fd_get_current(core->io);

	// Route 1: parse the binary via the public bin API directly, using
	// r_bin_reload -> r_bin_load_io -> r_bin_load_io2 -> ...
	// -> r_bin_object_set_items -> sections -> r_str_utf16_to_utf8.
	// This is a DIFFERENT entry into r_bin_load_io than cmd_open_bin's
	// "oba" path used by the reference harness.
	if (fd >= 0 && core->bin) {
		r_bin_reload(core->bin, fd, 0);
	}

	// Route 2: also drive the "obr" command (cmd_open_bin case 'r'),
	// which reaches r_core_bin_rebase -> r_bin_object_set_items directly,
	// a distinct caller of r_bin_object_set_items (and thus sections and
	// r_str_utf16_to_utf8) from r_bin_object_new.
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "obr 0x1000");

	// Route 3: force an explicit rebase through the public core API, the
	// uncovered r_core_bin_rebase entry point, with a value carved from
	// the input so mutations explore different baddr-dependent section
	// vaddr computations inside sections().
	ut64 baddr = 0;
	memcpy(&baddr, data, sizeof(ut32));
	r_core_bin_rebase(core, baddr);

	r_core_free(core);
	return 0;
}