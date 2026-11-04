#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: r_bin_mdmp_get_srwx — sibling mdmp format helper reached while mdmp
// sections/segments are built under r_bin_object_set_items.
//
// Anchor: keep the reference harness's exact byte-to-API mapping for the PoC
//   o malloc://<size> ; r_io_write_at(0,data,size) ; oba 0
// so the recorded MDMP PoC still flows into the mdmp plugin the same way.
//
// New route: instead of only "ia", drive the SAME parsed mdmp buffer through a
// DIFFERENT public entry point / command path that no accepted harness walks.
// We open the binary a second time via r_bin_reload / r_bin_load_as (which
// re-enters r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
// r_bin_object_set_items with a freshly re-wrapped buffer), and we additionally
// exercise the segment/section-info command surfaces ("iS", "iSS", "ie", "ir")
// that cause the plugin to walk its memory/section descriptors (the records
// r_bin_mdmp_get_srwx indexes into) rather than the module-name string path the
// original PoC crash took.
//
// The controlling fields (memory-list descriptor RVA / count) live inside the
// minidump header region; we let libFuzzer's mutations of the PoC vary them and
// never clamp them, so this harness drives THIS site toward values that violate
// "stream offsets index into a sufficiently large buffer".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	try {
		// --- ANCHOR: identical byte-to-API mapping as the reference harness ---
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);
		r_core_cmd0(r, "oba 0");

		// --- NEW ROUTE: drive the same parsed buffer through entry points /
		// command surfaces that walk the mdmp memory/section descriptor records
		// (r_bin_mdmp_get_srwx path) rather than the module-name string path. ---

		int fd = r_io_fd_get_current(r->io);
		RIODesc *desc = r_io_desc_get(r->io, fd);

		// Section/segment info commands: these force the plugin's sections() /
		// mem() descriptor walk, where get_srwx() reads file-controlled
		// permission/record data.
		r_core_cmd0(r, "iS");    // sections
		r_core_cmd0(r, "iSS");   // segments
		r_core_cmd0(r, "iSS.");  // segment at current offset
		r_core_cmd0(r, "ie");    // entrypoints
		r_core_cmd0(r, "ir");    // relocs / resources path

		// Re-enter the whole load chain via a DIFFERENT public entry point than
		// the "oba"/r_bin_load_io route the accepted harnesses use. r_bin_reload
		// re-wraps the buffer through r_buf_set_bytes again (decoupling later
		// parsed offsets from the size check) and re-runs set_items.
		if (desc) {
			r_bin_reload(r->bin, desc->fd, 0);
		}

		// And load it as an explicitly-named mdmp object through r_bin_load_as,
		// another public entry that funnels into r_bin_object_set_items but which
		// no accepted harness drives with this format name.
		if (desc) {
			r_bin_load_as(r->bin, "mdmp", 0, 0, 0, desc->fd, 0, 0, "mdmp");
		}

		// Touch the section info again after the reload so the freshly built
		// descriptor records are walked once more.
		r_core_cmd0(r, "iS");
		r_core_cmd0(r, "iSj"); // json formatting of the same section records
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	r_core_free(r);
	return 0;
}