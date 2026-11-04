#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H4 route: r_bin_object_set_items reached via a DIFFERENT public entry path
// than the reference harness. Instead of the "oba 0" / cmd_open_bin -> r_bin_load_io
// route, we drive the bytes through:
//   r_core_file_open (route-in, uncovered) -> r_bin_reload (route-in, uncovered)
//   -> r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new
//   -> r_bin_object_set_items -> cp->sections / cp->strings callbacks
// which unconditionally calls the plugin string callbacks on the freshly parsed,
// unvalidated object. The fuzzer owns the full container body so it can drive the
// stream/section tables that feed those callbacks (the controlling fields for H4).
//
// We also exercise r_bin_use_arch (another r_bin_object_new caller) so that the
// object is re-parsed on a sibling entry point, re-making the same unchecked-RVA
// assumption inside r_bin_object_set_items.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Initialise the library once; keep it for subsequent executions.
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
		// Request strings/sections/symbols processing so that
		// r_bin_object_set_items exercises the plugin string callbacks.
		r_config_set_i (g_core->config, "bin.strings", 1);
		r_config_set (g_core->config, "scr.interactive", "false");
		r_config_set_i (g_core->config, "scr.color", 0);
	}
	RCore *core = g_core;

	// Build an in-memory file whose body is the raw fuzz bytes. We do NOT prefix
	// or re-encode: the PoC's first bytes (the MDMP magic) stay at offset 0 so
	// plugin detection takes the same branch the recorded PoC exercised, while
	// letting mutations also reach other plugins (ELF/PE/etc.) whose string
	// callbacks make the same assumption.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", size);

	// NEW ROUTE: open through r_core_file_open (uncovered route-in) rather than
	// the reference harness's "o malloc://" command string.
	RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (!cf) {
		return 0;
	}
	int fd = cf->fd;

	// Populate the backing buffer with the fuzz bytes, same bytes-to-API mapping
	// as the reference harness (raw bytes, no length prefix).
	r_io_write_at (core->io, 0, data, size);

	// Drive the bytes into the touched region through r_bin_reload (uncovered
	// route-in): r_bin_reload -> r_bin_load_io -> r_bin_load_io2
	// -> r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items,
	// which invokes the matched plugin's sections/strings/symbols callbacks on
	// the unvalidated object -> the H4 site.
	r_bin_reload (core->bin, fd, 0);

	// Sibling re-entry: r_bin_use_arch is another caller of r_bin_object_new and
	// thus re-runs r_bin_object_set_items on a different entry point, re-making
	// the unchecked-string-RVA assumption. Carve the arch/bits selector from the
	// fuzz input so the fuzzer can steer which branch is taken.
	{
		ut8 sel = data[0];
		int bits = (sel & 1) ? 64 : 32;
		const char *arch = NULL;
		switch ((sel >> 1) & 3) {
		case 0: arch = "x86"; break;
		case 1: arch = "arm"; break;
		case 2: arch = "mips"; break;
		default: arch = "ppc"; break;
		}
		r_bin_use_arch (core->bin, arch, bits, NULL);
	}

	// Force the string/section/symbol callbacks to be walked again by the core,
	// in case the plugin deferred work. These are harmless if nothing loaded.
	r_core_cmd0 (core, "is");  // symbols -> cp->symbols
	r_core_cmd0 (core, "iz");  // strings -> cp->strings / r_bin_file_get_strings
	r_core_cmd0 (core, "iS");  // sections -> cp->sections (the crashing callback)

	// Clean up this file so the next execution starts fresh, but keep the core
	// (owned by us) alive for reuse. Do not free objects the library still owns.
	r_core_cmd0 (core, "o-*");

	return 0;
}