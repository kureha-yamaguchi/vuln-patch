#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: r_bin_load_io2 with a (possibly truncated) backing buffer.
// Route: cmd_open_bin ("oba <addr>") -> r_bin_load_io -> r_bin_load_io2
//        -> r_bin_file_new_from_bytes -> r_bin_object_new -> set_items
//        -> plugin sections() -> r_str_utf16_to_utf8.
// We keep the reference harness's byte-to-API mapping (malloc:// + write_at)
// so the recorded PoC still flows into the parser identically, then we EXPLORE
// by reloading the same fd's bytes at a fuzz-controlled base address so the
// plugin computes string RVAs against a buffer the loader may have sized short.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// --- ANCHOR: identical byte-to-API mapping as the reference harness ---
	// Create an in-memory file of exactly 'size' bytes and write the raw PoC
	// bytes into it unchanged (no prefix, no re-encoding).
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// --- EXPLORE: carve a base address from the tail of the input. ---
	// cmd_open_bin's "oba <addr>" path calls r_bin_load_io(core->bin,
	// desc->fd, addr, 0,0,0, NULL). We feed a fuzz-controlled addr so the
	// MDMP plugin derives string/stream RVAs relative to a shifted base
	// against a buffer that r_bin_load_io2 may have allocated short.
	// Give libFuzzer the whole range: do not clamp.
	ut64 addr = 0;
	{
		size_t take = size >= 8 ? 8 : size;
		for (size_t i = 0; i < take; i++) {
			addr = (addr << 8) | (ut64)data[size - 1 - i];
		}
	}

	// New route #1: load bin from the current fd at carved base address.
	// This drives r_bin_load_io -> r_bin_load_io2 directly.
	r_core_cmdf(core, "oba 0x%" PFMT64x, addr);

	// New route #2: load bin at explicit base 0 (anchor-equivalent), ensuring
	// the straight r_bin_load_io path with a full-length buffer is also taken.
	r_core_cmd0(core, "oba 0");

	// Now trigger the string-consuming plugin callbacks the same way the
	// reference harness does (analysis), which walks sections().
	r_core_cmd0(core, "ia");

	// Additional region drive: info + sections listing re-enter cp->sections
	// and the string formatters over the (possibly truncated) buffer.
	r_core_cmd0(core, "iS");
	r_core_cmd0(core, "i");

	r_core_free(core);
	return 0;
}