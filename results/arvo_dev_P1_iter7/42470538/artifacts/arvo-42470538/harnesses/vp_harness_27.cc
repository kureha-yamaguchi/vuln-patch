#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: drive r_bin_object_set_items -> cp->strings (o->strings = cp->strings(binfile))
// Keep the reference harness byte->API mapping for the PoC anchor (malloc:// + write + oba 0),
// then EXPLORE a new route: force R_BIN_REQ_STRINGS to be active and re-drive the parsed
// buffer through the strings callback dispatch via a different public entry point (r_bin_reload)
// and the string-listing commands (iz / izz) which re-invoke the plugin strings() path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// ---- ANCHOR: exact reference byte-to-API mapping so the PoC still triggers ----
	// open a malloc:// buffer sized to the input and write the raw bytes in.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Make sure the strings request rule is active so that r_bin_object_set_items
	// takes the `bin->filter_rules & R_BIN_REQ_STRINGS` branch and calls cp->strings.
	if (core->bin) {
		core->bin->filter_rules |= R_BIN_REQ_STRINGS;
		// lower minstrlen so the strings path is more eagerly exercised
		core->bin->minstrlen = 1;
	}

	// Anchor call: bind bin info to the freshly opened buffer. This is the PoC's own
	// route through r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new
	// -> r_bin_object_set_items. On the vulnerable build the PoC crashes here already.
	r_core_cmd0(core, "oba 0");

	// ---- EXPLORE: a NEW ROUTE into the same region through r_bin_reload ----
	// r_bin_reload is a not-yet-exercised public entry point that re-enters
	// r_bin_load_io -> ... -> r_bin_object_set_items, re-running the plugin's
	// strings()/sections() callbacks against the same buffer. This covers the
	// case where a fix guards one entry (cmd_open_bin) but not the reload route.
	{
		int fd = r_io_fd_get_current(core->io);
		if (fd >= 0 && core->bin) {
			// baddr 0; this drives r_bin_load_io2 -> r_bin_file_new_from_bytes ->
			// r_bin_object_new -> r_bin_object_set_items (strings dispatch) again.
			(void)r_bin_reload(core->bin, fd, 0);
		}
	}

	// ---- EXPLORE: drive the strings callback dispatch directly via iz/izz ----
	// These commands walk o->strings and force the plugin strings() path to run,
	// which for the minidump/other plugins reads string data at file-reported
	// offsets/lengths -- the same unchecked-length assumption as the sections()
	// site that crashed. Routing the parsed buffer through the strings listing is
	// the H5 sibling route.
	r_core_cmd0(core, "iz");   // strings in data sections
	r_core_cmd0(core, "izz");  // strings in the whole binary (forces plugin/raw walk)
	r_core_cmd0(core, "izj");  // json form exercises a different printer over same data

	// ---- Metamorphic oracle: strings listing must be idempotent ----
	// Any correct implementation returns the same string set on repeated queries
	// against an unchanged buffer. If re-listing yields a different count, the
	// parser read past buffer bounds (nondeterministic heap contents) -> report.
	{
		char *a = r_core_cmd_str_pipe(core, "izq~?");  // count of quiet strings
		char *b = r_core_cmd_str_pipe(core, "izq~?");  // same query again
		if (a && b && strcmp(a, b) != 0) {
			fprintf(stderr, "[oracle:izq-idempotence] strings count disagreed: '%s' vs '%s'\n", a, b);
			free(a);
			free(b);
			r_core_free(core);
			std::abort();
		}
		free(a);
		free(b);
	}

	r_core_free(core);
	return 0;
}