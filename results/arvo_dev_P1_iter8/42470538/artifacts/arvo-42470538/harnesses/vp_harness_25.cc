#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: r_bin_mdmp_get_srwx — reached while mdmp sections/segments are built
// under r_bin_object_set_items. We drive the same PoC bytes (kept in the exact
// reference mapping) through the bin loader, then exercise additional section /
// memory / segment parsing commands that walk file-controlled stream/record
// data, and re-load through a different public entry point (r_bin_reload /
// r_bin_load_io) so that on a fixed build the fuzzer explores that route.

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
		// malloc:// buffer sized to input, raw PoC bytes written at offset 0.
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, (const ut8 *)data, (int)size);

		// Reference harness does "oba 0" then "ia"; we keep "oba 0" which
		// drives r_bin_load_io -> ... -> r_bin_object_set_items -> sections().
		r_core_cmd0(r, "oba 0");

		// --- EXPLORE: drive the parsed mdmp state through additional section /
		// segment / memory parsers that index into the r_buf_set_bytes buffer
		// using file-controlled stream descriptor offsets/counts. These reach
		// r_bin_mdmp_get_srwx and the sibling format accessors. ---
		r_core_cmd0(r, "iS");    // sections (sections() -> srwx computation)
		r_core_cmd0(r, "iSS");   // segments
		r_core_cmd0(r, "iSj");   // sections as json (different formatting path)
		r_core_cmd0(r, "im");    // memory map / mem() plugin callback
		r_core_cmd0(r, "iz");    // strings in data sections
		r_core_cmd0(r, "ic");    // classes
		r_core_cmd0(r, "ie");    // entries
		r_core_cmd0(r, "ii");    // imports

		// --- NEW ROUTE: re-enter via r_bin_reload, a public entry point not
		// used by the existing harness set, on the current fd. This re-runs
		// the mdmp plugin load/parse on the same attacker-controlled buffer
		// through r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
		// -> r_bin_object_new -> r_bin_object_set_items, a distinct call order.
		{
			int fd = r_io_fd_get_current(r->io);
			if (fd >= 0) {
				RIODesc *desc = r_io_desc_get(r->io, fd);
				if (desc) {
					// Carve a baseaddr from the trailing fuzz bytes so the
					// fuzzer owns the rebase value feeding the reload path.
					ut64 baddr = 0;
					if (size >= 8) {
						memcpy(&baddr, data + size - 8, 8);
					}
					r_bin_reload(r->bin, desc->fd, baddr);
					// Also exercise the direct load_io public API with a
					// fuzzer-controlled offset, which lets descriptor RVAs
					// decouple from the buffer length check.
					ut64 off = 0;
					if (size >= 4) {
						off = (ut64)data[0] | ((ut64)data[1] << 8);
					}
					r_bin_load_io(r->bin, desc->fd, baddr, 0, 0, off, NULL);
				}
			}
		}

		// Re-run the section/memory walkers after reload so the sibling
		// accessors see the freshly-parsed (and possibly re-wrapped) buffer.
		r_core_cmd0(r, "iS");
		r_core_cmd0(r, "im");
		r_core_cmd0(r, "ia");
	} catch (...) {
		r_core_free(r);
		return 0;
	}

	r_core_free(r);
	return 0;
}