#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Root cause: r_str_utf16_to_utf8() trusts the UTF-16 source length derived
// from a file-controlled field (the misc_info / comment string length in the
// minidump plugin's sections() path), and reads past the end of the buffer
// that r_buf_set_bytes() sized from the actual input. Any bin plugin path that
// drives a file-controlled UTF-16 length into r_str_utf16_to_utf8 while the
// backing buffer is shorter is a sibling.
//
// The recorded PoC is an MDMP container whose embedded ELF/metadata lengths
// overshoot the 527-byte buffer. We keep the reference harness's byte mapping
// (raw bytes into a malloc:// io, written at offset 0) so the seed stays valid,
// then diverge by driving the parsed state through MULTIPLE bin-load entry
// points and the info/section/pe-versioninfo analysis commands that reach the
// crashing frame via sections()/r_bin_object_set_items/bin_pe_versioninfo.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Keep radare2 quiet/non-interactive and sandboxed.
	r_config_set_i(core->config, "scr.interactive", 0);
	r_config_set_i(core->config, "scr.color", 0);
	r_config_set_i(core->config, "cfg.debug", 0);

	// Anchor: same bytes-to-API mapping as the reference harness.
	// malloc:// of exactly `size`, raw bytes written at offset 0.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Primary route in: load bin from the current io fd at addr 0.
	// This drives r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items -> sections()/info().
	r_core_cmd0(core, "oba 0");

	// EXPLORE: additional analysis call paths that walk the freshly parsed
	// object and reach the UTF-16 conversion / section enumeration region.
	// Each of these exercises a different cp->* callback inside
	// r_bin_object_set_items and the cbin.c printers (incl. bin_pe_versioninfo
	// which is the direct caller of r_str_utf16_to_utf8).
	r_core_cmd0(core, "ia");    // info all (sections, symbols, strings, ...)
	r_core_cmd0(core, "iS");    // sections -> sections()
	r_core_cmd0(core, "is");    // symbols
	r_core_cmd0(core, "ii");    // imports
	r_core_cmd0(core, "iV");    // version info -> bin_pe_versioninfo / utf16
	r_core_cmd0(core, "iz");    // strings in data sections
	r_core_cmd0(core, "iH");    // headers / fields
	r_core_cmd0(core, "ic");    // classes
	r_core_cmd0(core, "ih");    // headers

	// Re-entrant / repeated use: reload and rebase drive r_bin_load_io and
	// r_core_bin_rebase -> r_bin_object_set_items along different code paths.
	r_core_cmd0(core, "obr 0");
	r_core_cmd0(core, "ia");

	// A second load-as-raw attempt through a sibling entry (ob with fd).
	r_core_cmd0(core, "ob 3");
	r_core_cmd0(core, "iS");

	r_core_free(core);
	return 0;
}