#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference target's byte-for-byte in-memory input.
	r_core_cmdf(r, "o malloc://%d", size);
	r_io_write_at(r->io, 0, data, size);

	// Load the same bytes through a different public command entry point.
	// Do not invoke the Swift demangler: malformed symbols can hit an
	// unrelated null dereference before binary parsing.
	char command[] = "oba 0";
	char sink[] = "cat >/dev/null";
	r_core_cmd_pipe(r, command, sink);

	r_core_cmd0(r, "ia");
	r_core_free(r);
	return 0;
}