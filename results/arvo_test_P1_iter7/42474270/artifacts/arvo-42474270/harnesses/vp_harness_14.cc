#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness's bytes->API mapping so the recorded PoC
	// remains a valid seed: open an in-memory buffer of exactly `size`
	// bytes and splice the fuzz bytes verbatim into it.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Enable demangling so Objective-C / class symbol strings are routed
	// through the demangler helpers (r_bin_demangle_objc and friends)
	// during symbol/class extraction in r_bin_object_set_items.
	r_config_set_i(r->config, "bin.demangle", 1);
	r_config_set_i(r->config, "bin.relocs", 1);
	r_config_set(r->config, "bin.lang", "objc");

	// NEW ROUTE: drive binary loading through r_core_bin_load, which is NOT
	// called by any accepted harness. It reaches info() and
	// r_bin_object_set_items(), the crash-region orchestrator that invokes
	// the plugin symbol/class callbacks and the Objective-C demangler.
	r_core_bin_load(r, NULL, UT64_MAX);

	// EXPLORE the demangling / symbol-extraction route further. These
	// commands walk the parsed symbol table, filter symbols, build classes
	// from symbols and demangle each name - feeding attacker-controlled
	// _OBJC_* / +[...] / -[...] strings into r_bin_demangle_objc, which
	// does strdup/strchr/pointer-walking on those strings trusting their
	// structure the same way the ELF comment path trusts section bounds.
	r_core_cmd0(r, "is");    // list symbols (triggers filter + demangle)
	r_core_cmd0(r, "isj");   // symbols as json
	r_core_cmd0(r, "ic");    // list classes (classes_from_symbols -> demangle)
	r_core_cmd0(r, "icj");   // classes as json
	r_core_cmd0(r, "ii");    // imports (import name demangling)

	r_core_free(r);
	return 0;
}