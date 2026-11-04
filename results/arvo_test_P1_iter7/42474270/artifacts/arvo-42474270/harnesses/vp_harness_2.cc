#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: drive the ELF info() callback via the same o/oba bin-open path as the
// reference harness. The PoC bytes are fed byte-for-byte into a malloc:// IO
// buffer exactly as the reference harness does, so the recorded PoC remains a
// valid seed; we then explore around that anchor by driving the same parsed
// state through additional bin-info / section / symbol extraction commands
// (the "ia" family and friends) which re-invoke cp->info and the rest of the
// cp-> callbacks over the same trusted-section-extent buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Keep per-input work small and bail on trivially empty input.
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// --- ANCHOR: identical byte-to-API mapping as the reference harness ---
	// Create a malloc:// map of exactly `size` bytes and splat the fuzz bytes
	// into it verbatim (no length prefix, no re-encoding). This is what makes
	// the recorded PoC a valid seed for this harness.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// oba 0 -> cmd_open -> cmd_open_bin -> r_bin_open_io ->
	//   r_bin_file_new_from_bytes -> r_bin_object_new ->
	//   r_bin_object_set_items -> cp->info == info() -> Elf* compiler extract.
	r_core_cmd0 (r, "oba 0");

	// --- EXPLORE: drive the freshly parsed bin state through more extractors ---
	// Each of these re-enters the bin-info / section / symbol / string paths in
	// r_bin_object_set_items (or re-reads already-populated info), exercising the
	// same "trust the declared section size/offset" assumption from additional
	// call sites and across re-entrant use. We keep them cheap and ignore output.
	r_core_cmd0 (r, "ia");   // all info (original reference command)
	r_core_cmd0 (r, "iI");   // binary info header
	r_core_cmd0 (r, "iS");   // sections (comment-section extent trusted here)
	r_core_cmd0 (r, "is");   // symbols (may re-drive demangle/comment paths)
	r_core_cmd0 (r, "ic");   // classes / class-from-symbols
	r_core_cmd0 (r, "iic");  // imports + classes

	// Re-open the same fd as a bin a second time: r_bin_reload / repeated
	// r_bin_open_io over the identical buffer drives r_bin_object_set_items
	// again, probing re-entrant trust of the same section extents.
	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}