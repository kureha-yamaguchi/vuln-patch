#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: drive Swift-mangled symbol demangling via r_bin_demangle_swift,
// reached when r_bin_object_set_items processes symbols of an opened file.
// Route-in function NOT used by prior harnesses: r_core_bin_rebase
// (calls r_bin_object_set_items again on an already-opened binary),
// plus r_core_cmd_str_pipe as an extra new route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// 1) Build a core once.
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// 2) Anchor: feed the PoC bytes to the API exactly as the reference
	//    harness does (malloc:// of Size, write bytes at 0, oba 0, ia).
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// 3) EXPLORE: open a NEW route into r_bin_object_set_items (and thus
	//    the symbol/demangling path that reaches r_bin_demangle_swift)
	//    via r_core_bin_rebase, which no accepted harness calls.
	//    Carve a rebase address from the tail of the fuzz input so the
	//    fuzzer can drive this field across its whole range.
	ut64 rebase = 0;
	if (size >= 8) {
		memcpy(&rebase, data + size - 8, 8);
	} else {
		for (size_t i = 0; i < size; i++) {
			rebase = (rebase << 8) | data[i];
		}
	}
	// This re-invokes r_bin_object_set_items on the parsed object,
	// re-running symbol filtering / Swift demangling on attacker-controlled
	// symbol strings.
	r_core_bin_rebase(r, rebase);

	// 4) EXPLORE further: another new route into the command/bin region
	//    that re-processes symbols and info. r_core_cmd_str_pipe is not
	//    exercised by prior harnesses. Drive the demangling-heavy commands.
	{
		char *out1 = r_core_cmd_str_pipe(r, "is");  // list symbols (demangle)
		free(out1);
		char *out2 = r_core_cmd_str_pipe(r, "ic");  // classes from symbols
		free(out2);
		char *out3 = r_core_cmd_str_pipe(r, "ia");  // all info again
		free(out3);
	}

	r_core_free(r);
	return 0;
}