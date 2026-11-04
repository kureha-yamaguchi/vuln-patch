#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H5: r_bin_object_set_items via cp->strings (o->strings = cp->strings(binfile))
//
// Route-in that NO accepted harness uses yet:
//   - r_core_bin_rebase()  (public: R_API int r_core_bin_rebase(RCore*, ut64))
//     which internally calls r_bin_object_set_items() again on the loaded
//     object, re-running cp->strings / cp->sections on a (possibly rebased)
//     buffer-relative view.  The reference harness only does "oba 0; ia".
//
// We keep the reference harness's byte-to-API mapping EXACTLY for the PoC:
//     o malloc://<size>  +  r_io_write_at(..., data, size)  +  "oba 0"
// so the recorded minidump PoC still reaches r_str_utf16_to_utf8 via the
// mdmp sections()/strings() callbacks.  Then we EXPLORE around that anchor:
// we force R_BIN_REQ_STRINGS to be active and drive the string-listing
// commands (iz / izz) which route into r_bin_object_set_items -> cp->strings,
// and we drive r_core_bin_rebase which re-enters r_bin_object_set_items.

static RCore *g_core = NULL;

static void ensure_init() {
	if (!g_core) {
		g_core = r_core_new();
		if (g_core) {
			// Make the run deterministic / non-interactive and quiet.
			r_config_set_i(g_core->config, "scr.interactive", 0);
			r_config_set_i(g_core->config, "scr.color", 0);
			r_config_set_i(g_core->config, "cfg.debug", 0);
			// Keep string scanning cheap-ish but enabled.
			r_config_set_i(g_core->config, "bin.minstr", 1);
		}
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1u << 20)) {
		return 0;
	}
	ensure_init();
	if (!g_core) {
		return 0;
	}
	RCore *r = g_core;

	// --- Anchor: identical byte-to-API mapping as the reference harness ---
	// Open an in-memory file sized to the input, write the raw bytes in.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, (const ut8 *)data, (int)size);

	// Carve one controlling nibble from the input to let libFuzzer steer
	// WHICH exploration route runs first, while never clamping the file bytes
	// themselves (the file content is written verbatim above).
	ut8 sel = data[0];

	// Load bin from the opened fd at base 0.  This is the anchored call that
	// reaches r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new
	// -> r_bin_object_set_items on the vulnerable build.
	r_core_cmd0(r, "oba 0");

	// --- Explore: drive cp->strings / cp->sections through NEW routes ---

	// Route A (NEW): r_core_bin_rebase() re-enters r_bin_object_set_items on
	// the current object, re-running the plugin sections()/strings() callbacks
	// against the buffer-relative view.  The reference harness never rebases.
	// Carve the rebase base address from the fuzz bytes so libFuzzer owns it.
	if (size >= 9) {
		ut64 baddr = 0;
		memcpy(&baddr, data + 1, sizeof(ut64));
		// Public entry point not used by any accepted harness.
		r_core_bin_rebase(r, baddr);
	} else {
		r_core_bin_rebase(r, 0);
	}

	// Route B (NEW): explicitly request the STRINGS path.  "iz"/"izz" force
	// r_bin_object_set_items' R_BIN_REQ_STRINGS branch (o->strings =
	// cp->strings(binfile)) to be consumed, which for mdmp/other plugins
	// walks file-reported offsets/lengths into the heap buffer.
	switch (sel & 3) {
	case 0:
		r_core_cmd0(r, "iz");    // strings in data sections
		break;
	case 1:
		r_core_cmd0(r, "izz");   // strings in the whole binary
		break;
	case 2:
		r_core_cmd0(r, "izzj");  // json variant, different formatter path
		break;
	default:
		r_core_cmd0(r, "iz*");   // r2-command formatter path
		break;
	}

	// Route C: sections listing (also goes through set_items' cp->sections,
	// the PoC's own crashing callback) -- exercised here via the command
	// interface rather than the reference harness's generic "ia".
	r_core_cmd0(r, "iS");

	// Clean up only what we created for this input: drop the opened binfiles
	// and files so the next iteration starts fresh without re-init cost.
	r_core_cmd0(r, "ob-*");
	r_core_cmd0(r, "o--");

	return 0;
}