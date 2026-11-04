#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: drive the mdmp memory-info / Memory64List parsing path.
// Keep the reference harness byte->API mapping EXACTLY so the recorded PoC
// still reaches r_str_utf16_to_utf8 via sections(); then open a NEW ROUTE by
// re-loading the same buffer through r_bin_reload / r_bin_load_io (public
// entry points no accepted harness calls) and by walking the mdmp
// mem/maps accessors with extra core commands.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- Exact reference mapping: this is what makes the PoC a valid seed. ---
	try {
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);

		// Anchor: same as reference. Loads bin from fd 0 at offset 0.
		// On the vulnerable build the mdmp PoC crashes inside here via
		// sections() -> r_str_utf16_to_utf8.
		r_core_cmd0(r, "oba 0");
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	// --- NEW ROUTE (runs on the fixed build, where the above no longer crashes) ---
	// Drive the same parsed mdmp state through additional parsers and through
	// public bin entry points not touched by other harnesses, so the fuzzer
	// explores the memory-info / Memory64List accessors (r_bin_mdmp_get_mem_info,
	// r_bin_mdmp_get_srwx) reached via cp->mem / cp->maps in r_bin_object_set_items.
	try {
		// Walk sections / maps / memory info of whatever plugin claimed the file.
		// These exercise cp->sections, cp->mem, cp->maps dispatched from
		// r_bin_object_set_items for the mdmp plugin.
		r_core_cmd0(r, "iS");   // sections
		r_core_cmd0(r, "iSS");  // segments / maps
		r_core_cmd0(r, "ir");   // relocs / resources
		r_core_cmd0(r, "il");   // libs
		r_core_cmd0(r, "iM");   // main
		r_core_cmd0(r, "ia");   // all info (reference did this too)
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	// Re-load the SAME buffer via a different public entry point: r_bin_reload.
	// This funnels the attacker-controlled mdmp streams through
	// r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items again, a route no accepted harness drives, so the
	// mem/maps accessors get re-run on freshly re-wrapped buffers.
	try {
		RIODesc *desc = r_io_desc_get(r->io, r->io ? r_io_fd_get_current(r->io) : -1);
		if (desc) {
			// r_bin_reload: public entry not yet exercised by the set.
			r_bin_reload(r->bin, desc->fd, 0);
			// r_bin_load_io: another unexercised public entry point into the
			// same crash region (bin.c:36 -> load_io2 -> object_new).
			r_bin_load_io(r->bin, desc->fd, 0, 0, 0, 0, NULL);
			// After re-load, re-walk the mem/maps accessors.
			r_core_cmd0(r, "iS");
			r_core_cmd0(r, "iSS");
		}
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	// Carve a small control knob from the tail bytes to let the fuzzer vary the
	// load base address through r_bin_load (yet another unexercised public
	// entry), without clamping the controlling field to a "safe" value.
	try {
		ut64 baddr = 0;
		if (size >= 8) {
			memcpy(&baddr, data + size - 8, sizeof(baddr));
		}
		RIODesc *desc = r_io_desc_get(r->io, r->io ? r_io_fd_get_current(r->io) : -1);
		if (desc) {
			// r_bin_load_io with a fuzzer-controlled base address: reaches the
			// same object_new/set_items funnel with a different offset so the
			// mdmp stream offsets are interpreted against a shifted mapping.
			r_bin_load_io(r->bin, desc->fd, baddr, 0, 0, 0, NULL);
			r_core_cmd0(r, "iM");
			r_core_cmd0(r, "iS");
		}
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	r_core_free(r);
	return 0;
}