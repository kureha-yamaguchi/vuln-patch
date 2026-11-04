#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: r_bin_object_new's load_bytes / offset-sz path.
//
// Root cause under test: a file-derived length drives a buffer read without a
// bounds check, so an unsigned subtraction (bytes_sz - offset, size - 8, etc.)
// can wrap and reach r_buf_read_at / r_buf_read as a negative-interpreted
// size_t. For PE this lives in bin_pe_get_certificate; the sibling here is
// r_bin_object_new, which computes `bytes_sz - offset` and `malloc(sz)` then
// `r_buf_read_at(binfile->buf, offset, bytes, sz)` while only trusting the
// caller-supplied offset/sz.
//
// Route: open the fuzz bytes as a malloc:// IO file, then drive r_bin_open_io
// (via "oba <addr>", which builds an RBinOptions with a caller-controlled
// offset/baseaddr/loadaddr and funnels into r_bin_file_new_from_bytes ->
// r_bin_object_new). We carve the offset/sz controlling fields from the first
// bytes and hand libFuzzer the whole range (no clamping), so mutations can push
// offset > bytes_sz and exercise the subtraction/malloc/read without the PE
// certificate path being the only way in.
//
// The remainder of the input is written verbatim into the IO buffer, keeping
// the reference harness's bytes->API mapping so the recorded PoC remains a
// valid seed (PE-shaped bytes still drive bin_pe_get_certificate too).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few control bytes plus some payload.
	if (size < 16) {
		return 0;
	}

	// Carve controlling fields from the head of the input. These become the
	// address argument(s) to the "oba"/"ob" open paths, which flow into
	// RBinOptions.offset / baseaddr / loadaddr and then into r_bin_object_new.
	// Give the fuzzer the full 64-bit range so it can drive offset past the
	// buffer size and trigger the wrapping subtraction.
	ut64 ctrl = 0;
	memcpy(&ctrl, data, sizeof(ctrl));

	const uint8_t *payload = data + 8;
	size_t payload_sz = size - 8;

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Open a backing IO buffer of the payload size and fill it with the bytes.
	r_core_cmdf(r, "o malloc://%zu", payload_sz);
	r_io_write_at(r->io, 0, payload, payload_sz);

	// Anchor: the straightforward "oba 0" path (same as the reference harness),
	// which parses the bytes with the detected plugin and reaches
	// r_bin_object_new with offset 0.
	r_core_cmd0(r, "oba 0");

	// Explore: re-open the bin with an attacker-controlled address. The "oba
	// <baddr> <mapaddr>" form sets opt.offset / opt.baseaddr / opt.loadaddr
	// from the parsed numbers and calls r_bin_open_io -> r_bin_file_new_from_bytes
	// -> r_bin_object_new. An out-of-range offset drives the `bytes_sz - offset`
	// subtraction and the `r_buf_read_at(buf, offset, bytes, sz)` sink.
	{
		char cmd[128];
		snprintf(cmd, sizeof(cmd), "oba 0x%llx", (unsigned long long)ctrl);
		r_core_cmd0(r, cmd);

		// Second form with both a base address and a map/offset address, each
		// derived from the same controlled value (rotated to diversify).
		ut64 other = (ctrl << 13) | (ctrl >> 51);
		snprintf(cmd, sizeof(cmd), "oba 0x%llx 0x%llx",
			(unsigned long long)ctrl, (unsigned long long)other);
		r_core_cmd0(r, cmd);
	}

	// Also drive a reload, another r_bin_open_io caller, with the controlled
	// address as base, to open a different route into the same region.
	{
		char cmd[128];
		snprintf(cmd, sizeof(cmd), "ob 0x%llx", (unsigned long long)ctrl);
		r_core_cmd0(r, cmd);
	}

	// Touch the analysis/info paths so the parsed object is actually consumed.
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}