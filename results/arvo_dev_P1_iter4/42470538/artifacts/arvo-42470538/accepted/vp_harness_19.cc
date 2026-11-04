#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_object_set_items is re-invoked by r_core_bin_rebase (public "obr"
// command via cmd_open_bin case 'r'). We load the fuzzed container the same way
// the reference harness does (so the recorded PoC maps byte-for-byte), then
// drive the SAME parsed object back through r_bin_object_set_items along a new
// route: r_core_bin_rebase re-runs the plugin's sections()/strings() callbacks
// on a rebased object, re-making the unchecked-string-RVA assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same bytes-to-API mapping as the reference harness: malloc:// of the
	// fuzz length, then write the raw bytes in at offset 0. No prefix, no
	// re-encoding. This keeps the recorded PoC a valid seed.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Parse the container through the bin loader. This reaches
	// r_bin_object_new -> r_bin_object_set_items the first time (anchor).
	// We take the current fd explicitly so we can later rebase that binfile.
	int fd = r_io_fd_get_current(r->io);
	if (fd >= 0) {
		// r_bin_load_io path (cmd_open_bin case 'a'/"oba").
		r_bin_load_io(r->bin, fd, 0, 0, 0, 0, NULL);
	}

	// NEW ROUTE: carve a rebase base address from the fuzz bytes and feed it
	// to the public "obr" command, which runs cmd_open_bin case 'r' ->
	// r_core_bin_rebase -> r_bin_object_set_items again on the already-parsed
	// (attacker-controlled) object. Give libFuzzer the whole 64-bit range for
	// the base so it can steer the rebased string-RVA arithmetic.
	ut64 baddr = 0;
	if (size >= 8) {
		memcpy(&baddr, data, 8);
	} else {
		memcpy(&baddr, data, size);
	}

	char cmd[64];
	// "obr <addr>" -> r_core_bin_rebase, the uncovered entry no accepted
	// harness calls. This re-drives sections()/strings() through
	// r_str_utf16_to_utf8 on a rebased object.
	snprintf(cmd, sizeof(cmd), "obr 0x%" PFMT64x, baddr);
	r_core_cmd0(r, cmd);

	// Second invocation with a different (mutator-driven) base, exercising the
	// re-entrant re-use of the same object through the rebase route.
	ut64 baddr2 = baddr ^ (ut64)size;
	snprintf(cmd, sizeof(cmd), "obr 0x%" PFMT64x, baddr2);
	r_core_cmd0(r, cmd);

	r_core_free(r);
	return 0;
}