#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <r_core.h>

// H2: r_str_utf16_to_utf8 (libr/util/str.c)
//
// Root cause: the helper trusts len_src and loops reading *in up to
// src + len_src/2 without validating that src+len_src stays inside a real
// allocation. Any caller that passes an over-long len_src trips the same
// out-of-bounds read the mdmp callsite does. A fix confined to bin_mdmp.c
// leaves this helper exploitable from every other caller.
//
// This harness takes the most direct route into the faulting frame: it hands
// r_str_utf16_to_utf8 a SHORT, exactly-sized heap buffer together with a
// fuzzer-owned len_src that may exceed the buffer. The fuzzer owns len_src,
// little_endian, and dst length; none are clamped to "safe" values, so a fix
// that only hardened the mdmp path still exposes the OOB read here.
//
// It also installs a return-contract oracle: the function documents its
// return as the number of UTF-8 bytes written, which must never exceed the
// destination length it was given. A fix that "silences" the crash by, e.g.,
// truncating len_src without keeping the output bound correct would be caught
// by the oracle even on inputs that no longer crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Layout we carve from the fuzz bytes:
	//   [0]      little_endian flag
	//   [1]      dst buffer length selector (actual dst size we allocate)
	//   [2..5]   len_src (32-bit LE) passed to the helper -- UNCLAMPED
	//   [6..]    the actual UTF-16 source payload (exactly-sized allocation)
	if (size < 6) {
		return 0;
	}

	int little_endian = (data[0] & 1);

	// Destination length the caller promises. Keep it in a sane but
	// fuzzer-controlled range so we exercise both tiny and roomy dsts.
	int len_dst = (int)data[1] + 1; // 1..256

	// Attacker-controlled source length -- this is the controlling field.
	// We deliberately do NOT clamp it to the real payload size.
	ut32 len_src_raw =
		((ut32)data[2]) |
		((ut32)data[3] << 8) |
		((ut32)data[4] << 16) |
		((ut32)data[5] << 24);
	int len_src = (int)len_src_raw;

	// The real source payload: everything after the 6-byte header, copied
	// into an EXACTLY-sized heap allocation so ASan can see any read past it.
	size_t payload_len = size - 6;
	ut8 *src = (ut8 *)malloc(payload_len ? payload_len : 1);
	if (!src) {
		return 0;
	}
	if (payload_len) {
		memcpy(src, data + 6, payload_len);
	}

	// Exactly-sized destination so an over-write past len_dst is also caught.
	ut8 *dst = (ut8 *)malloc((size_t)len_dst);
	if (!dst) {
		free(src);
		return 0;
	}

	int written = 0;
	// The helper is a pure C function and does not throw, but wrap defensively
	// in the project's style so any surprising C++ exception is swallowed.
	try {
		written = r_str_utf16_to_utf8(dst, len_dst, src, len_src, little_endian);
	} catch (...) {
		free(dst);
		free(src);
		return 0;
	}

	// ---- Return-contract oracle -------------------------------------------
	// For any correct implementation, the number of UTF-8 bytes reported as
	// written must never exceed the destination length it was handed, and a
	// non-error return must be non-negative and bounded. (The function uses
	// negative returns like -2 for malformed surrogate pairs.)
	if (written > len_dst) {
		fprintf(stderr,
			"[oracle:utf16_ret_overflow] r_str_utf16_to_utf8 reported %d bytes "
			"written into a %d-byte destination\n",
			written, len_dst);
		std::abort();
	}
	// -----------------------------------------------------------------------

	free(dst);
	free(src);
	return 0;
}