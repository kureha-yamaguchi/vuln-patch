#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

// H2: drive r_str_utf16_to_utf8 directly with a fuzzer-owned len_src that
// exceeds the real allocation, plus fuzzer-owned little_endian and a bounded
// destination. This is the helper itself -- the sibling site that every other
// caller funnels into -- reached through a route no mdmp/bin/cmd harness takes.
//
// The root cause is that r_str_utf16_to_utf8 trusts len_src and walks
// src .. src + len_src/2 without checking the source buffer is that large.
// Here the fuzzer owns len_src explicitly (carved, never clamped to the real
// size), so an over-long value trips the same OOB read the mdmp PoC does but
// from a completely different entry point.
//
// We additionally apply a metamorphic / invariant oracle on the return value:
// the function returns the number of bytes written into dst, which must never
// exceed len_dst, and must be non-negative on success (or -2 on a bad
// surrogate). A fix that silently clamps len_src but miscounts output would be
// caught here even without a sanitizer firing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// header: [0] little_endian flag, [1..4] extra len_src beyond the real
	// source size (big-endian carve), [5..8] destination buffer size.
	if (size < 9) {
		return 0;
	}

	int little_endian = data[0] & 1;

	// extra bytes to add to len_src past the end of the real source payload;
	// fuzzer fully owns this -- NOT clamped to the readable size.
	uint32_t extra =
		((uint32_t)data[1] << 24) |
		((uint32_t)data[2] << 16) |
		((uint32_t)data[3] << 8) |
		((uint32_t)data[4]);

	// destination buffer size, bounded so we allocate something sane but still
	// fuzzer-driven; keep small so the write loop is cheap.
	uint32_t dstlen = (((uint32_t)data[5] << 8) | (uint32_t)data[6]) & 0x3FFF;
	if (dstlen == 0) {
		dstlen = 1;
	}

	const uint8_t *payload = data + 7;
	size_t payload_sz = size - 7;

	// Allocate the source exactly as large as the real payload, so any len_src
	// that runs past payload_sz is a genuine out-of-bounds read -- mirroring
	// r_buf_set_bytes sizing the buffer to the file while the parsed length
	// field says something larger.
	ut8 *src = (ut8 *)malloc(payload_sz ? payload_sz : 1);
	if (!src) {
		return 0;
	}
	if (payload_sz) {
		memcpy(src, payload, payload_sz);
	}

	ut8 *dst = (ut8 *)malloc(dstlen);
	if (!dst) {
		free(src);
		return 0;
	}

	// len_src = real payload size + fuzzer-controlled overshoot. Capped at
	// INT_MAX because the API takes a signed int; the fuzzer still owns the
	// full positive range.
	long long len_src_ll = (long long)payload_sz + (long long)extra;
	if (len_src_ll > 0x7fffffffLL) {
		len_src_ll = 0x7fffffffLL;
	}
	int len_src = (int)len_src_ll;
	int len_dst = (int)dstlen;

	int ret = r_str_utf16_to_utf8(dst, len_dst, src, len_src, little_endian);

	// Invariant oracle: a correct conversion never reports writing more bytes
	// than the destination can hold. r_str_utf16_to_utf8 returns the number of
	// bytes written (or -2 on a malformed surrogate pair). Anything outside
	// [-2, len_dst] is a logic violation that no sanitizer would flag.
	if (ret > len_dst || ret < -2) {
		fprintf(stderr,
			"[oracle:utf16_ret] r_str_utf16_to_utf8 returned %d for len_dst=%d "
			"len_src=%d (out of valid range)\n",
			ret, len_dst, len_src);
		free(dst);
		free(src);
		std::abort();
	}

	free(dst);
	free(src);
	return 0;
}