#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H8: r_buf_insert_bytes — reach r_buf_read through a buffer-insert path where
// addr > size, so that (sz - addr) underflows and r_buf_read gets a huge/negative
// length. We drive the SAME PoC bytes into the library's real public API first
// (to keep the anchor valid and open the io/bin route), then build a separate
// in-memory RBuffer and call r_buf_insert_bytes with a fuzzer-controlled addr.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// --- Anchor route: feed the PoC bytes through the real bin/io load path,
	//     exactly as the reference harness maps bytes -> malloc:// buffer. ---
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", (int)size);
	if (size > 0) {
		r_io_write_at(r->io, 0, data, size);
	}
	// drive the same input into the bin-open path (reaches r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer).
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	// --- H8 route: exercise r_buf_insert_bytes on an in-memory RBuffer with a
	//     fuzzer-controlled addr that may exceed the buffer size, so the
	//     unchecked (sz - addr) subtraction underflows before r_buf_read. ---
	//
	// Carve an addr from the first 8 bytes; use the rest as the buffer payload.
	// Give libFuzzer the whole range for addr (no clamping to a "safe" value).
	if (size >= 8) {
		ut64 addr = 0;
		for (int i = 0; i < 8; i++) {
			addr = (addr << 8) | (ut64)data[i];
		}

		const uint8_t *payload = data + 8;
		size_t payload_len = size - 8;

		// Build a writable RBuffer from the payload. r_buf_new_with_bytes
		// copies the bytes, so we fully own the buffer and the library does not.
		RBuffer *b = r_buf_new_with_bytes(payload, (ut64)payload_len);
		if (b) {
			// Small bytes to insert, carved from the payload (or a fixed byte).
			ut8 ins[4];
			ins[0] = payload_len > 0 ? payload[0] : 0x41;
			ins[1] = payload_len > 1 ? payload[1] : 0x42;
			ins[2] = payload_len > 2 ? payload[2] : 0x43;
			ins[3] = payload_len > 3 ? payload[3] : 0x44;

			// This is the unfixed sibling site: if addr > r_buf_size(b),
			// r_buf_insert_bytes computes (sz - addr) which underflows and
			// passes a huge/negative length into r_buf_read.
			(void)r_buf_insert_bytes(b, addr, ins, sizeof(ins));

			r_buf_free(b);
		}
	}

	r_core_free(r);
	return 0;
}