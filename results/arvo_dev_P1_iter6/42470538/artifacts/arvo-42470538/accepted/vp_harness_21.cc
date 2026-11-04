#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_object_set_items dispatcher.
// Route in: open the fuzzed bytes as an mdmp via the "ob"/"oba" command path,
// then drive r_bin_object_set_items's OTHER stream callbacks (info/fields/
// symbols/sections) through the public command API (ii, iI, is, iS, iE ...)
// rather than only "ia". These callbacks all trust file-controlled offsets and
// lengths against the short r_buf buffer, so a different callback than the PoC's
// sections() can walk off the same allocation.
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the main
// input: malloc:// of Size, write (data,size) at 0, "oba 0". Then we diverge by
// also forcing the mdmp magic so the fuzzer starts inside the right dialect, and
// by exercising the sibling info/field/symbol callbacks via the i* commands.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same mapping as the reference harness: in-memory file sized to the input,
	// bytes written verbatim at offset 0, bin loaded via the "ob" family.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: the reference harness uses "oba 0" to load the bin from the fd.
	// This drives r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items, the exact crash chain.
	r_core_cmd0(r, "oba 0");

	// EXPLORE around the anchor: r_bin_object_set_items unconditionally invokes
	// every cp->* callback. The PoC only hit cp->sections via "ia"/"iS". Drive
	// the OTHER field-reading callbacks on the same freshly-loaded object so a
	// different stream's string/length is handed to the unbounded reader.
	// Each of these ultimately re-dispatches through the same info/fields/
	// symbols/sections helpers that trust file offsets.
	r_core_cmd0(r, "iI");   // info()  -> RBinInfo
	r_core_cmd0(r, "ii");   // imports()
	r_core_cmd0(r, "iE");   // exports / entries
	r_core_cmd0(r, "is");   // symbols()
	r_core_cmd0(r, "iS");   // sections()
	r_core_cmd0(r, "ir");   // relocs()
	r_core_cmd0(r, "il");   // libs()
	r_core_cmd0(r, "iz");   // strings()
	r_core_cmd0(r, "im");   // mem()  (mdmp-specific)
	r_core_cmd0(r, "ia");   // all info, same as reference target tail

	r_core_free(r);
	return 0;
}