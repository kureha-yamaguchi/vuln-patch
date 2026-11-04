#include <stdio.h>
#include <r_core.h>

// Assigned sibling site: r_bin_object_set_items (libr/bin/obj.c).
// Root cause: mdmp/other plugins hand file-controlled string offsets/lengths
// into r_str_utf16_to_utf8 without bounds-checking against the r_buf buffer.
// r_bin_object_set_items is the common funnel that invokes every plugin's
// sections/fields/info/mem parser, so any format's unchecked length reaches
// the OOB read through this dispatcher.
//
// NEW ROUTE: reach r_bin_object_set_items through r_bin_load_as / r_bin_load
// (public bin-level entry points, not called by any accepted harness) with an
// explicit in-memory malloc:// descriptor, before replaying the anchored
// `oba 0` path that the reference harness uses. On the fixed build, where the
// known crash is gone, both routes run and the fuzzer explores from there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	try {
		// --- Set up the in-memory file exactly like the reference harness:
		// malloc:// of the right size, then write the raw fuzz bytes in at 0.
		// This preserves the PoC's byte-to-API mapping (no prefix consumed,
		// no re-encoding) so the recorded PoC remains a valid crashing seed.
		r_core_cmdf (core, "o malloc://%d", (int)size);
		r_io_write_at (core->io, 0, data, size);

		// --- NEW ROUTE (driven before the anchor): pull the current fd and
		// push the same bytes through the bin-level public loaders that no
		// accepted harness exercises. These walk:
		//   r_bin_load_as -> r_bin_load_io -> r_bin_load_io2 ->
		//   r_bin_file_new_from_bytes -> r_bin_object_new ->
		//   r_bin_object_set_items  (the assigned H6 funnel)
		// with a file-controlled baseaddr carved from the fuzz bytes, giving
		// libFuzzer the full range of the controlling offset.
		RIODesc *desc = r_io_desc_get (core->io, r_io_fd_get_current (core->io));
		if (desc) {
			// Carve a base address / load offset from the first bytes so the
			// dispatcher sees attacker-controlled rebase values. Do not clamp.
			ut64 baddr = 0;
			for (int i = 0; i < 8 && (size_t)i < size; i++) {
				baddr = (baddr << 8) | data[i];
			}

			// Route A: r_bin_load_as with a fuzz-controlled base address.
			r_bin_load_as (core->bin, NULL, baddr, 0, 0, desc->fd, 0, 0, NULL);

			// Route B: r_bin_load (plain), a sibling public entry point.
			r_bin_load (core->bin, NULL, 0, 0, 0, desc->fd, 0);

			// Route C: r_bin_reload re-drives the same parse path again,
			// re-entrant use of the funnel with a mutated base.
			r_bin_reload (core->bin, desc->fd, baddr);
		}

		// --- ANCHOR (reference harness mapping, verbatim byte-to-API): this
		// is the exact path the recorded PoC was shaped for, so the seed still
		// triggers the known crash on the vulnerable build at r_str_utf16_to_utf8
		// via r_bin_object_set_items -> cp->sections.
		r_core_cmd0 (core, "oba 0");
		r_core_cmd0 (core, "ia");
	} catch (...) {
		r_core_free (core);
		return 0;
	}

	r_core_free (core);
	return 0;
}