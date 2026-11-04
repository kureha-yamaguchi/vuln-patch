#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4: r_bin_object_new — the "declared size trusted vs. real buffer" assumption.
//
// Route: instead of the reference harness's "oba 0" (which goes through
// cmd_open_bin -> r_bin_load_io), this harness drives the SAME bytes into
// r_bin_object_new via the public r_bin_load_as / r_bin_reload entry points,
// which call r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new
// along a path no accepted harness has taken.
//
// We deliberately open the underlying io buffer at an attacker-controlled
// base/load address and reload at an attacker-controlled baseaddr, so that
// o->obj_size = (bytes_sz >= sz + offset) ? sz : 0 is computed over an
// inconsistent (declared size vs. mapped bytes) pair — exactly the condition
// r_bin_object_new is lenient about before it dispatches to the plugin parser.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	// Carve controlling fields for the H4 site from the fuzz bytes.
	// These are given the full mutation range on purpose (no clamping to
	// "safe" values) so the fuzzer can drive baseaddr/loadaddr/offset into
	// the regime where (bytes_sz >= sz + offset) is violated or marginal.
	ut64 baseaddr = ((ut64) data[0] << 24) | ((ut64) data[1] << 16) |
	                ((ut64) data[2] << 8)  |  (ut64) data[3];
	ut64 loadaddr = ((ut64) data[4] << 8)  |  (ut64) data[5];
	ut64 reloadaddr = ((ut64) data[6] << 8) |  (ut64) data[7];

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Anchor: the PoC's bytes go into a malloc:// io buffer exactly as the
	// reference harness does (no re-encoding, no length prefix).
	char uri[64];
	snprintf (uri, sizeof (uri), "o malloc://%u", (unsigned) size);
	r_core_cmdf (core, "%s", uri);
	r_io_write_at (core->io, 0, data, size);

	int fd = r_io_fd_get_current (core->io);
	if (fd < 0) {
		r_core_free (core);
		return 0;
	}

	// NEW ROUTE 1: r_bin_load_as — public entry point feeding r_bin_load_io
	// -> r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new.
	// We pass an attacker-controlled baseaddr/loadaddr/fileoffset so the
	// size-consistency arithmetic in r_bin_object_new sees skewed values.
	// This drives the same parsed (mdmp/art/elf) state into sections() and
	// the UTF-16 converter via a path cmd_open_bin never took.
	(void) r_bin_load_as (core->bin, NULL, baseaddr, loadaddr,
	                      0 /* xtr_idx */, fd, core->bin->rawstr,
	                      0 /* fileoffset */, NULL);

	// NEW ROUTE 2: r_bin_reload — another public entry point into
	// r_bin_load_io with a different attacker-controlled baseaddr. On the
	// fixed build (where the original crash is gone) this re-enters the
	// region with re-skewed size/offset state, exercising r_bin_object_new
	// again under re-entrant/repeated use.
	(void) r_bin_reload (core->bin, fd, reloadaddr);

	// Drive the freshly loaded object through analysis/listing so the
	// plugin's size()/sections()/info() callbacks run (these are what
	// populate RBinSection entries and invoke r_str_utf16_to_utf8 for
	// module/section name strings).
	r_core_cmd0 (core, ".is*");
	r_core_cmd0 (core, "ia");
	r_cons_reset ();

	r_core_free (core);
	return 0;
}