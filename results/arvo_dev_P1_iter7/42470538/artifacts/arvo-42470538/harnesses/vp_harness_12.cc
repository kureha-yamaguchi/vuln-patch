#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H6: drive load of an 'MDMP'-dialect buffer so load_bytes -> r_bin_mdmp_new_buf
// parses streams whose directory sizes/RVAs may exceed the truncated file, then
// re-walk the same parsed object through a SECOND, not-yet-exercised route:
//   r_core_cmd(core, "obr ...") -> cmd_open_bin -> r_core_bin_rebase
//     -> r_bin_object_set_items -> cp->sections / cp->strings -> r_str_utf16_to_utf8
// This is a different caller chain into the crashing dispatcher than the
// reference harness's "oba 0" path, and uses r_core_cmd / r_core_cmd_str_pipe
// which no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Keep the reference harness byte-to-API mapping EXACTLY so the recorded
	// PoC still reaches the anchored load path unchanged.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor route (same as reference): load bin at offset 0.
	// This alone reproduces the known crash on the vulnerable build.
	r_core_cmd0(r, "oba 0");

	// ---- NEW ROUTE: re-parse / re-walk the same bytes through other public
	// entry points the accepted set does not use. On the FIXED build the crash
	// above is gone, so these actually run and explore the region. ----

	// Carve a file-controlled rebase address from the fuzz bytes so the
	// controlling value is given to the fuzzer, not clamped.
	ut64 rebase = 0;
	{
		size_t n = size < 8 ? size : 8;
		for (size_t i = 0; i < n; i++) {
			rebase = (rebase << 8) | (ut64)data[i];
		}
	}

	// obr -> cmd_open_bin -> r_core_bin_rebase -> r_bin_object_set_items.
	// This drives the same freshly-loaded object back through the sections/
	// strings dispatcher via a DIFFERENT caller than "oba 0"/".is*".
	char cmd[128];
	snprintf(cmd, sizeof(cmd), "obr 0x%" PFMT64x, rebase);
	r_core_cmd(r, cmd, 0);

	// Walk string/section/info extraction again through a piped command entry
	// (r_core_cmd_str_pipe), another unexercised public route into the region.
	char *out = r_core_cmd_str_pipe(r, "iz");
	free(out);
	out = r_core_cmd_str_pipe(r, "iS");
	free(out);
	out = r_core_cmd_str_pipe(r, "is");
	free(out);

	// Force a reload of bin data from the same fd, re-driving
	// r_bin_reload -> r_bin_load_io -> ... -> r_bin_object_set_items.
	r_core_cmd(r, "ob*", 0);

	r_core_free(r);
	return 0;
}