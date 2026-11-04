#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Same byte-to-API mapping as the reference harness.
	r_core_cmdf (r, "o malloc://%d", (int)Size);
	r_io_write_at (r->io, 0, Data, Size);

	// New route: drive the open-bin path through r_core_cmd directly
	// (log disabled) instead of the r_core_cmd0 wrapper.
	r_core_cmd (r, "oba 0", 0);

	// On fixed builds, continue exploring the loaded object through
	// different command entry points.
	r_core_cmd (r, "ia", 0);
	if (r->rcmd) {
		r_cmd_call_long (r->rcmd, "ia");
	}
	r_core_cmd (r, "iS", 0);
	r_core_cmd (r, "iz", 0);
	r_core_cmd (r, "ob", 0);

	r_core_free (r);
	return 0;
}