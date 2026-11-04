#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: drive ELF32 symtab/strtab Swift-demangle path (r_bin_demangle_swift),
// reached via r_bin_filter_symbols / classes_from_symbols in
// r_bin_object_set_items. Anchor on the reference harness byte mapping so the
// recorded PoC still fires at Elf32_r_bin_elf_compiler, then open new routes:
//   - enable bin.filter + symbol/class/demangle request rules
//   - r_core_bin_rebase  (not-yet-exercised entry into r_bin_object_set_items)
//   - r_core_cmd_str_pipe (not-yet-exercised entry into cmd/subst)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Open an in-memory file of exactly `size` bytes, same as the reference
	// harness, then write the fuzz bytes verbatim at offset 0. This preserves
	// the PoC byte-to-API mapping so the anchored crash still reproduces.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// NEW ROUTE: turn on the filter + request rules that drive symbol/class
	// demangling (r_bin_filter_symbols -> r_bin_demangle_swift) and language
	// detection (classes_from_symbols). These flags change which cp-> callbacks
	// r_bin_object_set_items invokes on the attacker-controlled buffer.
	r_config_set (r->config, "bin.filter", "true");
	r_config_set (r->config, "bin.demangle", "true");
	r_config_set (r->config, "bin.classes", "true");
	r_config_set (r->config, "bin.strings", "true");
	r_config_set_i (r->config, "bin.minstr", 1);

	// Anchor: load bin from the current fd (cmd_open_bin -> r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items),
	// exactly like the reference harness's "oba 0".
	r_core_cmd0 (r, "oba 0");

	// Drive the symbol / demangle path explicitly. These commands walk the
	// parsed symbols and run demangling, exercising r_bin_demangle_swift on
	// any strtab entry starting with _T / __T, plus class extraction.
	r_core_cmd0 (r, "is");    // list symbols (triggers symbol callback + filter)
	r_core_cmd0 (r, "isq");   // quieter symbol enumeration
	r_core_cmd0 (r, "ic");    // classes (classes_from_symbols on swift langs)
	r_core_cmd0 (r, "icc");   // class methods

	// NEW ROUTE: r_core_bin_rebase re-enters r_bin_object_set_items directly,
	// a path no existing harness takes. Carve the rebase address from the
	// first bytes so the fuzzer can steer it across the whole range.
	ut64 rebase = 0;
	{
		size_t take = size < 8 ? size : 8;
		for (size_t i = 0; i < take; i++) {
			rebase = (rebase << 8) | (ut64)data[i];
		}
	}
	r_core_bin_rebase (r->core ? (RCore *)r : r, rebase);

	// NEW ROUTE: r_core_cmd_str_pipe -> r_core_cmd_subst, re-running the info /
	// demangle extraction through a different cmd entry than the reference.
	char *out = r_core_cmd_str_pipe (r, "ia");
	free (out);

	// Also drive the original "ia" anchor to keep the known crash reachable.
	r_core_cmd0 (r, "ia");

	r_core_free (r);
	return 0;
}