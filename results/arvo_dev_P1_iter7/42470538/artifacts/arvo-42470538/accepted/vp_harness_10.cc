#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: drive r_bin_object_set_items via cp->strings during bin load.
// Route-in that no accepted harness uses: enable R_BIN_REQ_STRINGS filter
// rules explicitly via "e bin.rawstr" / command path, then force the strings
// callback to run by listing strings ("is") in addition to the anchored load.
//
// We keep the reference harness's EXACT byte-to-API mapping for the PoC:
//   o malloc://<size> ; r_io_write_at(0, data, size) ; oba 0
// so the recorded mdmp PoC still reaches r_bin_object_set_items ->
// cp->sections / cp->strings -> r_str_utf16_to_utf8 unchanged.
//
// Then we EXPLORE: we also exercise the strings callback path with "is"
// (string listing) which drives o->strings consumers, a public entry point
// not used by the accepted harnesses. We deliberately avoid r_core_bin_rebase
// and any dex re-entry teardown that produced the unrelated UAF.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Make the strings filter rule active and encourage the strings
	// callback path to be taken during set_items.
	r_core_cmd0(r, "e bin.strings=true");
	r_core_cmd0(r, "e bin.rawstr=false");

	// Same mapping as the reference harness: in-memory buffer, raw bytes.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: this is the exact call that drives r_bin_load_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items.
	// On the vulnerable build the mdmp sections/strings callback overreads
	// into r_str_utf16_to_utf8 here, same as the PoC.
	r_core_cmd0(r, "oba 0");

	// EXPLORE: drive the strings callback path explicitly. "is" lists the
	// strings produced by cp->strings (o->strings), a consumer route none of
	// the accepted harnesses take. On a fixed build (where the anchored load
	// no longer overreads) the whole harness runs and the fuzzer explores
	// the strings path from here.
	r_core_cmd0(r, "is");
	r_core_cmd0(r, "isq");

	r_core_free(r);
	return 0;
}