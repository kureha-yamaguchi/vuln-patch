#include <stdio.h>
#include <r_core.h>

// First-harness route into Elf32_r_bin_elf_compiler.
//
// Anchor: keep the reference harness's bytes-to-API mapping exactly —
// the PoC bytes become the contents of a malloc:// file, written at
// offset 0, then bound as a bin object. The crash region is reached via
// the "ia" command (info -> Elf_(r_bin_elf_compiler)) through
// r_core_cmd0 -> cmd_open -> cmd_open_bin -> r_bin_open_io ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items ->
// info -> Elf32_r_bin_elf_compiler.
//
// Divergence from the reference harness: instead of only driving "ia",
// we exercise sibling entry points into the SAME parsed ELF state that
// also route back through the bin-object / info path (reload, rebase,
// and the raw ".is*" info-structured command), so mutations of the PoC
// can reach Elf_(r_bin_elf_compiler) along more than one path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (4 * 1024 * 1024)) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Same bytes->API mapping as the reference harness: file of exact size,
	// payload written verbatim at offset 0 (no length prefix, no re-encoding).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Bind the raw bytes as a bin object at address 0.
	r_core_cmd0(r, "oba 0");

	// Primary route into the touched region (ia -> info -> elf_compiler).
	r_core_cmd0(r, "ia");

	// Sibling routes through the same bin-object / info machinery that
	// also funnel back into Elf_(r_bin_elf_compiler) on re-parse/reinfo.
	r_core_cmd0(r, ".is*");   // structured info dump, re-reads compiler/comment
	r_core_cmd0(r, "obr 0");  // rebase -> r_bin_object_set_items -> info
	r_core_cmd0(r, "oba 0");  // re-bind -> fresh object_new/set_items path
	r_core_cmd0(r, "ia");     // re-run info over the re-bound state

	r_core_free(r);
	return 0;
}