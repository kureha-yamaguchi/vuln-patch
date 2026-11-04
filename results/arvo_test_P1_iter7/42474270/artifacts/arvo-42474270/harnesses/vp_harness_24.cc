#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: drive the PoC bytes into r_bin_object_set_items via a NEW public route.
//
// The reference harness opens malloc://, loads bin with "oba 0", then "ia".
// That walks: cmd_open -> cmd_open_bin -> r_bin_open_io -> ... ->
// r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler.
//
// This harness keeps the exact byte-to-API mapping (data,size written verbatim
// into malloc://), but reaches the region through a DIFFERENT public entry
// point: r_core_bin_load() (libr/core/cfile.c) instead of the "oba"/cmd_open
// path, and r_core_bin_rebase() (which itself calls r_bin_object_set_items
// per the call graph) -- neither of which any accepted harness calls. Both
// drive the same parsed ELF state through the compiler-extraction code along a
// route the fix did not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Same byte-to-API mapping as the reference harness: open an in-memory
	// buffer sized to the input, then write the raw bytes verbatim at 0.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// NEW ROUTE 1: reach the bin-load region through r_core_bin_load(), the
	// public cfile.c entry (callgraph: r_core_bin_load -> r_core_cmd/info and
	// ultimately the plugin info() path). This is a different public entry
	// than cmd_open_bin's "oba", exercising r_core_file_do_load_for_io_plugin
	// -> r_bin_open_io -> r_bin_object_new -> r_bin_object_set_items.
	// baddr = carved from the first bytes so the fuzzer can vary it freely
	// (do NOT clamp -- the controlling field for the overflow is the
	// section/base arithmetic).
	ut64 baddr = 0;
	size_t take = size < 8 ? size : 8;
	for (size_t i = 0; i < take; i++) {
		baddr = (baddr << 8) | data[i];
	}
	r_core_bin_load (core, NULL, baddr);

	// NEW ROUTE 2: r_core_bin_rebase() calls r_bin_object_set_items() directly
	// (per the call graph: r_bin_object_set_items <- r_core_bin_rebase), so
	// re-driving the already-parsed object through a rebase forces the
	// info()/compiler extraction to run again against a (possibly) different
	// baddr -- a re-entrant path into the same trust-the-section-extent code
	// that the "oba" route never takes.
	r_core_bin_rebase (core, baddr);

	// Also exercise the generic info/analysis command on this loaded object so
	// the compiler-string extraction definitely runs in this process even if
	// the load path above short-circuited.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}