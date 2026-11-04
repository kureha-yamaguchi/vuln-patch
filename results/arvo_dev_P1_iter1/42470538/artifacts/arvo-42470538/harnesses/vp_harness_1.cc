#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Sibling-bug probe for the mdmp/art -> r_str_utf16_to_utf8 heap-buffer-overflow.
//
// Root cause: a bin plugin's sections()/info()/versioninfo() path hands an
// attacker-sized UTF-16 buffer (length/offset taken from the parsed file,
// not clamped to the backing RBuffer) into r_str_utf16_to_utf8, which reads
// past the allocation. The crash was reached via "oba 0" -> r_bin_load_io ->
// r_bin_object_new -> r_bin_object_set_items -> plugin->sections() and the
// ".is*"/"ia" style info dumping that walks UTF-16 strings.
//
// The reference harness drives "oba 0" + "ia" generically. Here we keep that
// exact bytes->API mapping (malloc:// of the raw input, no re-encoding) as the
// anchor, then EXPLORE the same parsed state through many sibling info/section
// dumping commands and alternative bin-load entry points. These exercise other
// plugins (PE versioninfo, ELF, mach-o) and other call paths into the same
// r_bin_object_set_items / sections / r_str_utf16_to_utf8 region, which is
// where other length-vs-allocation mismatches of the same kind would surface.

static void run(RCore *r, const char *cmd) {
	r_core_cmd0 (r, cmd);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Keep radare2 in non-interactive / sandbox-friendly state.
	r_config_set_i (r->config, "scr.interactive", 0);
	r_config_set_i (r->config, "scr.color", 0);
	r_config_set_i (r->config, "cfg.debug", 0);

	// --- ANCHOR: identical bytes->API mapping as the reference harness ---
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Load the bin object at offset 0 (drives r_bin_load_io -> r_bin_object_new
	// -> r_bin_object_set_items -> plugin->sections()).
	run (r, "oba 0");

	// The original crash path: "ia" dumps all info (imports/symbols/sections/..)
	// which walks the plugin-produced UTF-16 strings through r_str_utf16_to_utf8.
	run (r, "ia");

	// --- EXPLORE: sibling info/section dumping paths over the SAME state ---
	// These re-enter r_bin_* info walkers and the various plugin sections()/
	// info() producers, including PE versioninfo (bin_pe_versioninfo ->
	// r_str_utf16_to_utf8) which is the direct caller of the faulting frame.
	run (r, ".is*");    // apply symbols as flags (sibling of "ia")
	run (r, "is");      // symbols
	run (r, "ii");      // imports
	run (r, "iS");      // sections
	run (r, "iS*");
	run (r, "ie");      // entrypoints
	run (r, "ir");      // relocs
	run (r, "iz");      // strings in data sections (UTF walking)
	run (r, "izz");     // strings whole binary
	run (r, "iV");      // version info (PE versioninfo -> utf16_to_utf8)
	run (r, "iI");      // binary info header
	run (r, "il");      // libraries
	run (r, "ic");      // classes
	run (r, "iH");      // headers
	run (r, "iR");      // resources

	// --- EXPLORE: re-load via sibling bin entry points on the same fd/io ---
	// These reach r_bin_load_io2 / r_bin_object_new through different callers
	// than cmd_open_bin, exercising re-entrant object creation on the same
	// backing buffer (potential double-set / stale-length siblings).
	run (r, "ob");      // list / re-raise bin objects
	run (r, "obr 0");   // rebase (r_core_bin_rebase -> r_bin_object_set_items)
	run (r, "oba 0");   // re-add bin object (re-enter the whole chain)
	run (r, "ia");      // and re-dump, re-walking UTF-16 strings

	r_core_free (r);
	return 0;
}