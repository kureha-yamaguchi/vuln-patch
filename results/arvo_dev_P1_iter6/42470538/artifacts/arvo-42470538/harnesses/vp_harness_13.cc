#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H8: reach a plugin's own sections()/process_constructors path (bin_elf.c)
// as a sibling of the MDMP sections() crash. Keep the reference harness's
// exact byte->API mapping for the anchor so the recorded PoC still fires,
// then open NEW routes: r_bin_load / r_bin_reload on the open fd, plus
// ELF-forced analysis commands that drive constructor/section parsing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Keep per-input work small; bail on trivially small inputs.
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// --- ANCHOR: identical byte->API mapping to the reference harness ---
	// malloc:// backing of exactly `size` bytes, then raw-write the fuzz
	// bytes verbatim (no prefix, no re-encoding).
	r_core_cmdf(core, "o malloc://%u", (unsigned) size);
	r_io_write_at(core->io, 0, data, size);

	// The reference harness crashes right here via "oba 0" -> cmd_open_bin
	// -> r_bin_load_io -> ... -> sections -> r_str_utf16_to_utf8 for the MDMP
	// PoC. We FIRST drive the SAME bytes through DIFFERENT public entry
	// points so that on the FIXED build (where the MDMP crash is gone) the
	// rest of this harness runs and the fuzzer explores the new routes.

	int fd = r_io_fd_get_current(core->io);

	// NEW ROUTE 1: r_bin_load() — a public bin entry point not called by any
	// accepted harness. It reaches r_bin_load_io -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items, where whichever plugin
	// r_bin_get_binplugin_by_bytes selects (ELF, from the embedded ELF
	// header in these bytes, or MDMP) has its sections()/constructor logic
	// invoked. For ELF this is process_constructors()'s sibling sections().
	if (fd >= 0) {
		r_bin_load(core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr);
	}

	// NEW ROUTE 2: r_bin_reload() — another public bin entry point not in
	// the accepted set; re-drives object creation/set_items on the same fd,
	// exercising re-entrant parsing of the same buffer.
	if (fd >= 0) {
		r_bin_reload(core->bin, fd, 0);
	}

	// --- ANCHOR call last among the bin-loads: reproduce the PoC path.
	// Same command the reference harness uses, same semantics.
	r_core_cmd0(core, "oba 0");

	// Now drive deeper through field/section/constructor-reading callbacks.
	// These run cp->sections / cp->fields / entries / symbols on whatever
	// plugin got selected, i.e. the ELF sections()/process_constructors path
	// as well as the generic string extraction that reaches the UTF16 helper.
	r_core_cmd0(core, "is");   // symbols
	r_core_cmd0(core, "iS");   // sections -> plugin sections() callback
	r_core_cmd0(core, "ie");   // entrypoints / constructors
	r_core_cmd0(core, "ii");   // imports
	r_core_cmd0(core, "iI");   // info (file_type/baddr etc.)
	r_core_cmd0(core, "ia");   // all-of-the-above aggregate (reference mode)

	r_core_free(core);
	return 0;
}