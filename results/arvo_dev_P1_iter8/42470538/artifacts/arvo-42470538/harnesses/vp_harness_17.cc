#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: r_str_utf16_to_utf8 — the helper trusts len_src and loops reading *in
// up to in + len_src/2 without validating src+len_src against a real
// allocation. Any caller forwarding a file-derived over-long length trips the
// same OOB read. Here we are that caller directly: we own len_src and
// little_endian, and give the fuzzer the whole range so it can drive len_src
// past the end of a genuinely-sized source allocation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need at least: 4 bytes len_src, 4 bytes len_dst, 1 byte little_endian,
	// then the actual source payload.
	if (size < 9) {
		return 0;
	}

	// Carve the controlling fields explicitly, UNCLAMPED so the fuzzer can
	// push len_src past the real source allocation.
	int32_t len_src = (int32_t)((uint32_t)data[0] |
		((uint32_t)data[1] << 8) |
		((uint32_t)data[2] << 16) |
		((uint32_t)data[3] << 24));
	int32_t len_dst = (int32_t)((uint32_t)data[4] |
		((uint32_t)data[5] << 8) |
		((uint32_t)data[6] << 16) |
		((uint32_t)data[7] << 24));
	int little_endian = data[8] & 1;

	const uint8_t *payload = data + 9;
	size_t payload_len = size - 9;

	// Allocate the SOURCE buffer at exactly payload_len so ASan knows its real
	// extent. len_src is independent and attacker-controlled, which is the
	// stated root cause: len_src need not match the allocation.
	ut8 *src = (ut8 *)malloc(payload_len ? payload_len : 1);
	if (!src) {
		return 0;
	}
	if (payload_len) {
		memcpy(src, payload, payload_len);
	}

	// Bound len_dst to a sane upper limit for allocation only (it controls the
	// output buffer size, not the OOB read we are probing). Keep the fuzzer's
	// low bits so the output-space branch logic still varies.
	int32_t dst_cap = len_dst;
	if (dst_cap < 0) {
		dst_cap = -dst_cap;
	}
	// Keep allocation modest but let the value itself stay wide for the branch
	// comparisons inside the helper.
	size_t dst_alloc = (size_t)(dst_cap & 0xFFFF) + 8;
	ut8 *dst = (ut8 *)malloc(dst_alloc);
	if (!dst) {
		free(src);
		return 0;
	}
	memset(dst, 0, dst_alloc);

	// Drive the assigned site directly with a fuzzer-controlled len_src that
	// may run past the end of `src`. This is the route the mdmp-callsite fix
	// cannot harden.
	int written = -1;
	try {
		written = r_str_utf16_to_utf8(dst, len_dst, src, len_src, little_endian);
	} catch (...) {
		free(src);
		free(dst);
		return 0;
	}

	// Oracle: the helper documents its return as the number of bytes written
	// into dst (len_dst = dst - outstart), bounded by the output buffer, or
	// -2 on a malformed surrogate pair. For any correct implementation the
	// number of produced bytes can never exceed the destination length the
	// caller passed. If it does, the function wrote past what it was told the
	// output buffer could hold — a relation no sanitizer checks when the
	// overrun happens to stay in-bounds of the (possibly larger) allocation.
	if (written >= 0 && len_dst >= 0 && written > len_dst) {
		fprintf(stderr,
			"[oracle:utf16-overwrite] r_str_utf16_to_utf8 reported %d bytes "
			"written into a %d-byte destination\n", written, len_dst);
		free(src);
		free(dst);
		std::abort();
	}

	free(src);
	free(dst);
	return 0;
}