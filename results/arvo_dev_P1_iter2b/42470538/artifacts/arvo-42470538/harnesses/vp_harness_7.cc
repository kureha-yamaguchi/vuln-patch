#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness's byte-to-API mapping exactly:
	// create a malloc:// of the right size, write the raw bytes to it,
	// then drive bin loading over the same bytes.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: this is the reference harness's route into the crash region
	// (oba 0 -> cmd_open_bin -> r_bin_load_io -> ... -> sections -> r_str_utf16_to_utf8).
	r_core_cmd0(r, "oba 0");

	// EXPLORE: open a NEW route into the same region through a different
	// public entry point not used by accepted harnesses.
	// r_bin_reload re-runs r_bin_load_io over the same fd, re-entering
	// r_bin_object_new / r_bin_object_set_items / sections with a fresh
	// object on top of the already-created binfile state.
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		// reach region via r_bin_reload -> r_bin_load_io -> r_bin_load_io2
		r_bin_reload(r->bin, fd, 0);
		// reach region via r_bin_load_as with an explicit file offset,
		// a distinct route (r_bin_load_as -> r_bin_load_io) that varies
		// the offset/loadaddr parameters feeding r_bin_object_new.
		r_bin_load_as(r->bin, "malloc://", 0, 0, 0, fd, r->bin->rawstr, 0, NULL);
	}

	// Drive the rebase route, which independently re-invokes
	// r_bin_object_set_items (-> sections -> r_str_utf16_to_utf8) with a
	// mutated base address pulled from the input bytes.
	ut64 baddr = 0;
	if (size >= 8) {
		for (int i = 0; i < 8; i++) {
			baddr = (baddr << 8) | data[i];
		}
	}
	r_core_bin_rebase(r, baddr);

	// Also exercise an info/section dump path over the parsed object via a
	// different command string route, then a str_pipe route.
	r_core_cmd0(r, ".is*");
	char *out = r_core_cmd_str_pipe(r, "iS");
	free(out);

	r_core_free(r);
	return 0;
}