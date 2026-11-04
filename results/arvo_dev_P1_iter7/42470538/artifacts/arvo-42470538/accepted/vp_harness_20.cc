#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: drive the minidump 'sections' path, but open a NEW ROUTE into the region.
//
// The reference harness opens via "oba 0" (cmd_open_bin -> r_bin_load_io) and
// then analyses with "ia". Accepted harnesses already walk that and the
// r_bin_reload / r_bin_load_as / cmd_search_bin routes.
//
// This harness instead reaches r_bin_object_set_items -> sections() through
// r_core_bin_rebase (the OTHER static caller of r_bin_object_set_items,
// reached via the "obr" command handled in cmd_open_bin). That caller is in
// the 'not yet exercised' list and is NOT in the accepted-harness call list.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC:
//   o malloc://SIZE ; io_write_at(0,data,size) ; oba 0
// so the recorded PoC still reaches the mdmp plugin and sections() overreads.
// Then we additionally drive the rebase route so that on the fixed build the
// fuzzer explores the new path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Exact reference byte-to-API mapping: create a malloc:// buffer sized to
	// the input and write the raw bytes into it, no prefix, no re-encoding.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Anchor: load the bin object. "oba 0" routes cmd_open_bin -> r_bin_load_io
	// -> r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> (mdmp) sections() -> r_str_utf16_to_utf8.
	r_core_cmd0 (r, "oba 0");

	// NEW ROUTE: carve a rebase address from the leading fuzz bytes and drive
	// the "obr" command. cmd_open_bin's 'r' case calls r_core_bin_rebase(),
	// which is the second static caller of r_bin_object_set_items and re-runs
	// the whole plugin item-population (including sections()/strings()) against
	// the same buffer -- a path no accepted harness exercises. We do NOT clamp
	// the address: the fuzzer gets the full range so the rebase+re-parse can
	// expose a sibling overread at the same root cause.
	{
		ut64 baddr = 0;
		size_t n = size < 8 ? size : 8;
		for (size_t i = 0; i < n; i++) {
			baddr = (baddr << 8) | (ut64)data[i];
		}
		r_core_cmdf (r, "obr 0x%" PFMT64x, baddr);
	}

	r_core_free (r);
	return 0;
}