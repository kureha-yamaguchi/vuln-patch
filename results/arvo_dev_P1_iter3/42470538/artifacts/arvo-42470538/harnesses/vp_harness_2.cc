#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H3: sections (bin_mdmp/bin_art).
//
// Route into the region: load the fuzzed bytes as a malloc:// fd, then drive
// r_bin_load_io() via the "ob" family of commands (cmd_open -> cmd_open_bin ->
// r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes ->
// r_bin_object_new -> r_bin_object_set_items -> cp->sections / cp->size), which
// is the exact chain that calls the plugin's sections() handler on the parsed
// mdmp/art object. Where the reference harness drives "oba 0" + "ia", we drive
// the bin-object re-load path ("obr", "ob") and a rebase ("r_core_bin_rebase"
// indirectly via "obr") so that sections() is re-invoked through
// r_core_bin_rebase -> r_bin_object_set_items as well as the initial load.
//
// The bytes-to-API mapping is preserved verbatim from the reference harness:
// the raw (data,size) is written into a malloc:// buffer of exactly Size bytes,
// so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// 1) Create a backing buffer of exactly `size` bytes and fill it with the
	//    fuzzed input. Same mapping as the reference harness (no length prefix,
	//    no re-encoding) so the recorded PoC is still a direct seed.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// 2) Carve a controlling field for the exploration: use one byte of the
	//    fuzz input to pick a rebase base address, which is passed unclamped
	//    into r_core_bin_rebase -> r_bin_object_set_items -> cp->sections.
	//    This gives libFuzzer control over the baddr that sections() uses when
	//    building RBinSection entries (image_base / vaddr fields).
	ut64 rebase = 0;
	if (size >= 8) {
		memcpy(&rebase, data + (size - 8), 8);
	} else {
		rebase = (ut64)data[0];
	}

	// 3) Drive r_bin_load_io through the bin-object load path. This is the
	//    anchored route that reaches sections() / r_str_utf16_to_utf8 for the
	//    mdmp plugin. "oba 0" loads the bin from the current fd (cmd_open_bin
	//    'a' case -> r_bin_load_io).
	r_core_cmd0(core, "oba 0");

	// 4) EXPLORE: re-drive sections() through a *different* entry than the
	//    initial object_new. r_core_bin_rebase() calls r_bin_object_set_items()
	//    again, re-invoking cp->sections and cp->size with an attacker-chosen
	//    base address — a route the reference harness never takes.
	r_core_cmd0(core, "ob*");            // list objects (r_core_bin_list)
	r_core_cmdf(core, "obr 0x%" PFMT64x, rebase); // rebase -> r_bin_object_set_items -> sections
	r_core_cmd0(core, "ob");             // re-raise / re-walk current object

	// 5) Also exercise the section-consuming command so that the RBinSection
	//    list built by sections() (sizes derived from trusted header fields)
	//    is actually walked.
	r_core_cmd0(core, "iS");             // list sections
	r_core_cmd0(core, ".is*");           // import section info (as cmd_open_bin does)

	r_cons_reset();
	r_core_free(core);
	return 0;
}