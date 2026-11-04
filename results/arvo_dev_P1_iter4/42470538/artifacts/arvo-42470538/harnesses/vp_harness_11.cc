#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: Drive the MDMP load path (load_bytes / r_bin_mdmp_new_buf) via the
// public radare2 command API, reaching r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items ->
// sections() -> r_str_utf16_to_utf8.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC
// (malloc:// buffer filled with the raw bytes, loaded via "oba 0"), so the
// recorded MDMP PoC still reaches the crashing site. We then EXPLORE around
// that anchor by driving the same parsed buffer through DIFFERENT public
// entry points into the same region: r_bin_reload and r_bin_load_as, which
// re-run the MDMP parse/load (r_bin_mdmp_new_buf / load_bytes) with the same
// unvalidated stream directory RVAs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same byte-to-API mapping as the reference harness: raw bytes placed
	// into an in-memory malloc:// buffer, no length prefix, no re-encoding.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: this is the reference harness's load path; "oba 0" ->
	// cmd_open_bin -> r_bin_load_io -> ... -> sections() -> utf16_to_utf8.
	r_core_cmd0(r, "oba 0");

	// EXPLORE: drive the same parsed MDMP buffer back through the region via
	// sibling public entry points that the reference harness does not call.
	// These re-enter r_bin_load_io2 -> r_bin_file_new_from_bytes ->
	// r_bin_object_new, re-running the MDMP parse (r_bin_mdmp_new_buf /
	// load_bytes) with the same unchecked stream-directory / string RVAs.
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		// r_bin_reload: re-parses the current fd's bytes at a new baseaddr,
		// a distinct route into r_bin_load_io / r_bin_object_new.
		r_bin_reload(r->bin, fd, 0);

		// r_bin_load_as: force the mdmp plugin explicitly so the branch is
		// taken even if autodetection differs, another route into the parse.
		r_bin_load_as(r->bin, "malloc://0", 0, 0, 0, fd, 0, 0, "mdmp");

		// Plain r_bin_load variant too, exercising its own io2 call chain.
		r_bin_load(r->bin, "malloc://0", 0, 0, 0, fd, 0);
	}

	r_core_free(r);
	return 0;
}