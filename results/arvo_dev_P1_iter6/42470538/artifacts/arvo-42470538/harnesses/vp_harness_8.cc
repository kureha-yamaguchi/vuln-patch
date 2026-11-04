#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: cmd_search_bin (another caller of r_bin_load_io2).
//
// Route: map the fuzz bytes as an in-memory 'malloc://' file shaped as an MDMP
// container, then drive a search-over-binary command ('/') so that the search
// command path (cmd_search_bin) invokes r_bin_load_io2 -> r_bin_file_new_from_bytes
// -> r_bin_object_new -> r_bin_object_set_items -> sections -> r_str_utf16_to_utf8.
//
// This differs from the reference harness (which uses 'oba 0' + 'ia') by taking
// the SEARCH command family route into r_bin_load_io2 instead of the open/analyze
// route. The fuzzer owns the mdmp bytes (including the stream directory offsets
// and the module/misc stream string RVA/length fields that control the unbounded
// UTF-16 read). We splice the fuzz bytes into the MDMP container so the library
// starts inside the right dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	static RCore *core = NULL;
	if (!inited) {
		inited = 1;
		core = r_core_new();
		if (core) {
			// keep things fast & non-interactive
			r_config_set_i(core->config, "scr.interactive", 0);
			r_config_set_i(core->config, "scr.color", 0);
			r_config_set_i(core->config, "cfg.debug", 0);
		}
	}
	if (!core) {
		return 0;
	}
	if (size < 8) {
		return 0;
	}

	// Build the MDMP container in the harness: force the 'MDMP' magic so the
	// mdmp plugin takes the branch, then splice the fuzz bytes behind it so the
	// fuzzer controls the header/stream-directory/version-string fields that
	// drive the unbounded r_str_utf16_to_utf8 read.
	//
	// Layout of our mapped buffer: "MDMP" + <fuzz bytes[4..]>.
	// We keep the overall size equal to `size` so the recorded 527-byte PoC
	// (which already begins with 'MDMP') maps through unchanged.
	size_t buf_sz = size;
	ut8 *buf = (ut8 *)malloc(buf_sz ? buf_sz : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, buf_sz);
	// Enforce the magic so we stay in the mdmp dialect even under mutation.
	if (buf_sz >= 4) {
		buf[0] = 'M';
		buf[1] = 'D';
		buf[2] = 'M';
		buf[3] = 'P';
	}

	// Map it as an in-memory file.
	char cmd[128];
	snprintf(cmd, sizeof(cmd), "o malloc://%u", (unsigned)buf_sz);
	r_core_cmd0(core, cmd);
	r_io_write_at(core->io, 0, buf, buf_sz);
	free(buf);

	// Make the mdmp plugin parse this freshly written buffer. Use the search
	// command family: searches over the current file can trigger the bin
	// loading of mapped regions via cmd_search_bin -> r_bin_load_io2, which is
	// a DIFFERENT caller of r_bin_load_io2 than the open/analyze path.
	//
	// '/m' is the magic/binary-structure search; '/c' code search; plain '/'
	// string/keyword search. Drive several so mutation can reach the parsing
	// path regardless of exact flags.
	r_core_cmd0(core, "/m");       // magic search -> loads bin info of regions
	r_core_cmd0(core, "/c jmp");   // code search path
	r_core_cmd0(core, "/ AAAA");   // keyword search path

	// Also exercise the direct bin-load-via-search surrounding the mapped fd:
	// seek the whole mapped range and re-run the magic search so cmd_search_bin
	// sees a non-trivial interval.
	snprintf(cmd, sizeof(cmd), "/m @ 0..%u", (unsigned)buf_sz);
	r_core_cmd0(core, cmd);

	// Clean up the mapped file so the core does not accumulate state across
	// iterations (the core itself is kept resident for speed).
	r_core_cmd0(core, "o-*");

	return 0;
}