#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: r_bin_object_new's load_bytes / offset-sz handling.
//
// Anchor: keep the reference harness's exact byte-to-API mapping so the recorded
// PoC still reaches bin_pe_get_certificate via oba/r_bin_open_io ->
// r_bin_file_new_from_bytes -> r_bin_object_new. The PoC bytes go straight into
// a malloc:// buffer and are loaded as a binary, unchanged, no re-encoding.
//
// Explore: drive r_bin_open_io with attacker-controlled RBinOptions offset/sz
// (via the "oba <baddr> <addr>" / "oba <addr>" command forms in cmd_open_bin,
// which set opt.offset/opt.loadaddr/opt.sz) so that r_bin_object_new sees an
// offset/sz that violates the `bytes_sz >= sz + offset` assumption and lets the
// `bytes_sz - offset` subtraction / malloc(sz) / r_buf_read_at(..., sz) path
// pass a wrapped/huge length to r_buf_read_at. Let the fuzzer mutate the carved
// offset values freely (no clamping).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// --- Anchor: identical byte-to-API mapping as the reference harness ---
	r_core_cmdf(r, "o malloc://%d", (int)size);
	if (size) {
		r_io_write_at(r->io, 0, data, size);
	}

	// Reference-equivalent load (offset 0): reproduces the original route into
	// bin_pe_get_certificate / r_bin_object_new for the seeded PoC.
	r_core_cmd0(r, "oba 0");

	// --- Explore: carve offset/base values and re-drive r_bin_open_io ---
	// cmd_open_bin's "oba <baddr> <addr>" form sets opt.offset = addr and
	// opt.loadaddr = addr, opt.sz = 1MB, then calls r_bin_open_io on the current
	// fd. That reaches r_bin_object_new with a nonzero offset, exercising the
	// `bytes_sz >= sz + offset` / `bytes_sz - offset` / r_buf_read_at(..., sz)
	// path (H2). Feed it attacker-controlled offsets derived from the input.
	if (size >= 8) {
		// Carve two 32-bit values (endianness arbitrary — just need variety the
		// fuzzer can steer). Do NOT clamp: give libFuzzer the whole range.
		uint64_t off =
			((uint64_t)data[0]) |
			((uint64_t)data[1] << 8) |
			((uint64_t)data[2] << 16) |
			((uint64_t)data[3] << 24);
		uint64_t base =
			((uint64_t)data[4]) |
			((uint64_t)data[5] << 8) |
			((uint64_t)data[6] << 16) |
			((uint64_t)data[7] << 24);

		char cmd[128];

		// "oba <baddr> <addr>" : sets offset == addr, baseaddr == baddr.
		snprintf(cmd, sizeof(cmd), "oba 0x%llx 0x%llx",
			(unsigned long long)base, (unsigned long long)off);
		r_core_cmd0(r, cmd);

		// "oba <addr>" : sets offset == baseaddr == loadaddr == addr.
		snprintf(cmd, sizeof(cmd), "oba 0x%llx", (unsigned long long)off);
		r_core_cmd0(r, cmd);

		// A large offset near/over the buffer size to drive the subtraction
		// toward the wrap/over-read boundary.
		snprintf(cmd, sizeof(cmd), "oba 0x%llx",
			(unsigned long long)(off + (uint64_t)size));
		r_core_cmd0(r, cmd);
	}

	// Re-entrant / sibling trigger: reload the current fd as a bin again, which
	// goes back through r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new, exercising the certificate read on repeated load.
	r_core_cmd0(r, "ob*");

	r_core_free(r);
	return 0;
}