#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H4: drive the parsed RBinObject through r_bin_object_set_items via the
// ALTERNATE caller, r_core_bin_rebase, which the call graph lists as the
// second (and only non-r_bin_object_new) caller of r_bin_object_set_items.
// This re-enters cp->info -> Elf32_r_bin_elf_compiler along a route no
// accepted harness takes. The main-input mapping (malloc:// + write + oba)
// matches the reference harness so the recorded PoC stays a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// 1) Anchor: same bytes-to-API mapping as the reference harness.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// Parse the ELF (or whatever the plugin picks) into a bin object.
	// This is the PoC's own route; on the vulnerable build the crash in
	// Elf32_r_bin_elf_compiler may happen here already.
	r_core_cmd0 (core, "oba 0");

	// 2) NEW ROUTE: carve a rebase address from the fuzz bytes and drive the
	// already-parsed object back through r_bin_object_set_items via
	// r_core_bin_rebase. Give libFuzzer the whole 64-bit range for baddr so
	// the REBASE_PADDR arithmetic and the re-run of cp->info/compiler
	// extraction see hostile offsets. This is a distinct caller of
	// r_bin_object_set_items from r_bin_object_new.
	ut64 baddr = 0;
	size_t take = size < sizeof (baddr) ? size : sizeof (baddr);
	memcpy (&baddr, data, take);

	// r_core_bin_rebase -> r_bin_object_set_items -> cp->info -> compiler
	r_core_bin_rebase (core, baddr);

	// Also exercise another unexercised sibling entry: list the bin files,
	// which walks the (possibly rebased) objects / plugin callbacks again.
	r_core_bin_list (core, 0);

	// Re-rebase to a second carved address to probe re-entrant set_items.
	if (size >= 2 * sizeof (ut64)) {
		ut64 baddr2 = 0;
		memcpy (&baddr2, data + sizeof (ut64), sizeof (ut64));
		r_core_bin_rebase (core, baddr2);
	}

	r_core_free (core);
	return 0;
}