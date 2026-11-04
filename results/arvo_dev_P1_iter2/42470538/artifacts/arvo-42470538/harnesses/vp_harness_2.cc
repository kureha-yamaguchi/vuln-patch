#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Build a malloc:// backing the fuzzed bytes, same bytes-to-API mapping
	// as the reference harness (raw payload, no re-encoding).
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Pick the fd of the file we just opened.
	int fd = r_io_fd_get_current(core->io);
	RIODesc *desc = r_io_desc_get(core->io, fd);

	if (desc) {
		// NEW ROUTE: instead of the "oba 0" command path (cmd_open ->
		// cmd_open_bin -> r_bin_load_io), drive the same bytes straight
		// into the public RBin loaders that no accepted harness calls.
		// These all funnel into r_bin_load_io2 -> r_bin_file_new_from_bytes
		// -> r_bin_object_new -> r_bin_object_set_items -> sections,
		// i.e. the exact region of the known crash, by a different entry.

		// 1) r_bin_load_as: explicit load-as with an offset.
		//    reaches r_bin_load_io -> ... -> r_bin_object_new.
		ut64 baseaddr = 0;
		if (size >= 2) {
			baseaddr = ((ut64)data[0] << 8) | (ut64)data[1];
		}
		r_bin_load_as(core->bin, NULL, baseaddr, 0, 0, desc->fd, core->bin->rawstr, 0, NULL);

		// 2) r_bin_reload: re-parse the same fd under a (possibly different)
		//    base address. Exercises the reload entry point into the region.
		r_bin_reload(core->bin, desc->fd, baseaddr ^ 0x1000);

		// 3) r_bin_load: the generic public loader, again into the same chain.
		r_bin_load(core->bin, NULL, 0, 0, 0, desc->fd, core->bin->rawstr);
	}

	// After the alternate load routes, also walk the info/sections commands so
	// that on a FIXED build (where the known crash is gone) the fuzzer has new
	// state to explore from.
	r_core_cmd0(core, "iS");
	r_core_cmd0(core, "ia");

	r_core_free(core);
	return 0;
}