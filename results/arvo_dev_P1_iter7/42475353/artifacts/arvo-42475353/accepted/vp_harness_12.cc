#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H7: r_buf_insert_bytes -> r_buf_read with underflowed (sz - addr) length.
//
// Root cause: r_buf_insert_bytes computes `sz - addr` and passes it to
// r_buf_read without checking addr <= sz. When addr > sz the subtraction
// underflows to a huge size_t, and r_buf_read then does
// memset(buf + r, ..., len - r) with a negative-size parameter.
//
// New route: this harness calls r_buf_new_with_bytes + r_buf_insert_bytes
// (r_buf_insert_bytes is not called by any accepted harness) with an
// attacker-controlled insert address carved from the fuzz input.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// ---- ANCHOR: feed the PoC bytes to the bin-open path exactly like the
	// reference harness does (same byte-to-API mapping, no prefix consumed),
	// so the recorded PoC still drives the known region. ----
	RCore *r = r_core_new ();
	if (r) {
		r_core_cmdf (r, "o malloc://%d", (int)size);
		r_io_write_at (r->io, 0, data, size);
		r_core_cmd0 (r, "oba 0");
		r_core_cmd0 (r, "ia");
		r_core_free (r);
	}

	// ---- NEW ROUTE: exercise r_buf_insert_bytes with addr > size. ----
	// Carve the insert address from the first 8 bytes of the fuzz input so
	// the fuzzer fully owns it; the remainder is the buffer payload.
	if (size < 8) {
		return 0;
	}

	ut64 addr = 0;
	for (int i = 0; i < 8; i++) {
		addr = (addr << 8) | (ut64)data[i];
	}

	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// Build a writable in-memory buffer from the payload bytes.
	RBuffer *b = r_buf_new_with_bytes (payload, (ut64)payload_len);
	if (!b) {
		return 0;
	}

	ut64 bsz = r_buf_size (b);

	// Keep the insert addr in a range that is cheap but still lets the
	// fuzzer push it past the buffer size (which triggers sz - addr
	// underflow inside r_buf_insert_bytes -> r_buf_read). Do NOT clamp to
	// addr <= bsz; that is the whole point of the controlled field. We only
	// bound the allocation side (sz + length) by using a small insert body.
	//
	// Mask down so we don't attempt an insane r_buf_resize(bsz + length)
	// allocation, but still allow addr to exceed bsz.
	addr &= 0xffffull; // 0 .. 65535 — can exceed a small payload's size

	// Small insert body so the r_buf_resize(sz + length) stays cheap.
	ut8 ins[4];
	for (int i = 0; i < 4; i++) {
		ins[i] = (i < (int)payload_len) ? payload[i] : 0;
	}
	size_t ins_len = 4;

	// Oracle: after a successful insert, the buffer must have grown by
	// exactly ins_len. r_buf_insert_bytes returning a non-negative value is
	// its success signal.
	int rv = r_buf_insert_bytes (b, addr, ins, ins_len);
	if (rv >= 0) {
		ut64 nsz = r_buf_size (b);
		if (addr <= bsz && nsz != bsz + ins_len) {
			fprintf (stderr,
				"[oracle:insert-size] insert at addr=%llu into bsz=%llu "
				"grew to %llu, expected %llu\n",
				(unsigned long long)addr,
				(unsigned long long)bsz,
				(unsigned long long)nsz,
				(unsigned long long)(bsz + ins_len));
			std::abort ();
		}
	}

	r_buf_free (b);
	return 0;
}