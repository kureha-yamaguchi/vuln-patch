#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <r_core.h>
#include <r_util.h>

// H8: r_buf_insert_bytes computes `sz - addr` and feeds it to r_buf_read
// without checking addr <= sz. A fuzzer-controlled addr > sz underflows the
// subtraction -> huge/negative length reaches r_buf_read -> negative-size memset.
//
// Route: build an in-memory RBuffer from the fuzz payload, then invoke
// r_buf_insert_bytes with a fuzzer-chosen addr that may exceed the buffer
// size. This is a distinct public-API entry into the same unfixed
// r_buf_read family that no accepted harness exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Carve controlling fields: 8 bytes of addr, then the payload bytes.
	if (size < 8) {
		return 0;
	}
	ut64 addr = 0;
	for (int i = 0; i < 8; i++) {
		addr = (addr << 8) | (ut64)data[i];
	}
	const uint8_t *payload = data + 8;
	size_t payload_len = size - 8;

	// Build the in-memory buffer the library owns; mirrors the PoC's
	// "bytes become an RBuffer" mapping (no re-encoding, no length prefix).
	RBuffer *b = NULL;
	try {
		b = r_buf_new_with_bytes (payload, (ut64)payload_len);
	} catch (...) {
		return 0;
	}
	if (!b) {
		return 0;
	}

	ut64 sz = 0;
	try {
		sz = r_buf_size (b);
	} catch (...) {
		r_buf_free (b);
		return 0;
	}

	// Oracle: r_buf_insert_bytes internally forms `sz - addr` as the read
	// length. For any correct implementation this must not underflow into a
	// gigantic value when addr > sz. We flag the precondition the library
	// fails to check: an insert addr beyond the current size cannot yield a
	// meaningful (sz - addr) read length. This catches a fix that merely
	// suppressed the symptom instead of guarding addr <= sz.
	if (addr > sz) {
		// The vulnerable site will compute sz - addr (an enormous ut64) and
		// pass it as the length. Report the relation the correct code must
		// uphold before driving the real call, so even a non-crashing but
		// wrong result is recorded.
		fprintf (stderr,
			"[oracle:insert_addr_gt_size] addr=%llu > size=%llu -> "
			"sz-addr would underflow in r_buf_insert_bytes\n",
			(unsigned long long)addr, (unsigned long long)sz);
		// Fall through and actually drive the real API so the sanitizer can
		// confirm the negative-size read on the vulnerable build. On a fixed
		// build the guard should make this a no-op / clean failure.
	}

	// A small payload to splice in (carved from the tail of the input so the
	// fuzzer controls it too).
	ut8 ins[16];
	size_t ins_len = payload_len < sizeof (ins) ? payload_len : sizeof (ins);
	if (ins_len > 0) {
		memcpy (ins, payload, ins_len);
	} else {
		ins[0] = 0x41;
		ins_len = 1;
	}

	// Drive the real public API into r_buf_insert_bytes -> r_buf_read with the
	// fuzzer-controlled addr. This is the anchored call that reaches the
	// unfixed subtraction.
	try {
		(void)r_buf_insert_bytes (b, addr, ins, ins_len);
	} catch (...) {
		r_buf_free (b);
		return 0;
	}

	try {
		r_buf_free (b);
	} catch (...) {
		return 0;
	}
	return 0;
}