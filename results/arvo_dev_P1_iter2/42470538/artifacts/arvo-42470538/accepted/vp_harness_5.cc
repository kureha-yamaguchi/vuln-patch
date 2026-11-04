#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// 1) Build the in-memory file exactly the way the reference harness does,
	//    so the recorded PoC remains a valid seed (same bytes-to-API mapping).
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Grab the current fd so we can drive the uncovered reload route.
	int fd = r_io_fd_get_current(core->io);

	// 2) NEW ROUTE-IN: r_bin_reload() is an uncovered public entry point into
	//    the same region (r_bin_reload -> r_bin_load_io -> r_bin_load_io2 ->
	//    r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
	//    -> sections -> ...). No accepted harness calls r_bin_reload.
	if (fd >= 0) {
		// derive a fuzz-controlled baseaddr from the leading bytes so mutation
		// can steer the rebase/section math that feeds the vuln site.
		ut64 baddr = ((ut64)data[0] << 24) | ((ut64)data[1] << 16) |
		             ((ut64)data[2] << 8) | (ut64)data[3];
		r_bin_reload(core->bin, fd, baddr);
	}

	// 3) Second NEW ROUTE: r_core_bin_rebase is a *different* caller of
	//    r_bin_object_set_items than r_bin_object_new. Drive it both via the
	//    public API and (through the command) via cmd_open_bin's "obr".
	{
		ut64 rebase = ((ut64)data[size >> 1]) << 8;
		r_core_bin_rebase(core, rebase);
	}

	// Also exercise the "obr" open-bin rebase command path, which re-enters
	// r_core_bin_rebase and then ".is*" — a route distinct from "oba"/"ia".
	r_core_cmd0(core, "obr 0");

	// Finally take the anchored route so the recorded PoC still reaches the
	// known crash site on the vulnerable build, but only after the new routes
	// above have run (so the fixed build explores them).
	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "is");

	r_core_free(core);
	return 0;
}