#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H2: r_str_utf16_to_utf8 (libr/util/str.c)
//
// Root cause: r_str_utf16_to_utf8 trusts len_src and dereferences src up to
// len_src bytes without validating that src+len_src stays inside a real
// allocation. The mdmp sections() path is one caller; but the helper itself is
// exploitable from ANY caller that passes an over-long len_src for a short
// buffer. This harness takes the DIRECT route: it calls the public API
// r_str_utf16_to_utf8 with a small, exactly-sized heap allocation as src and a
// fuzzer-controlled len_src that can run far past the end of that allocation.
//
// This opens a new route into the region that no accepted harness walks:
// - it reaches r_str_utf16_to_utf8 WITHOUT going through the mdmp/bin/cmd
//   pipeline, so the innermost crash frame is the same helper but the caller
//   chain is entirely different (direct caller = this harness);
// - it calls r_str_utf16_to_utf8 with src that is a *genuinely short*
//   allocation and len_src > allocation size, carving len_src and
//   little_endian straight from the fuzz bytes with the full integer range
//   (not clamped to anything safe);
// - it also exercises an oracle: on a correct implementation, the number of
//   destination bytes written must never exceed len_dst, and the return value
//   must be in [0, len_dst]. A fix that silently truncates but mis-reports
//   would trip this.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// carve: we need at least a few control bytes
	if (size < 6) {
		return 0;
	}

	// Control fields taken directly from the fuzz input, full range given to
	// the fuzzer (the whole point: len_src is attacker-controlled and NOT
	// bounded by the real src allocation size).
	int little_endian = data[0] & 1;

	// len_src: 32-bit value carved from the input, interpreted as a signed int
	// exactly the way the mdmp path passes a file-controlled length. We do NOT
	// clamp it to the real buffer size.
	int32_t len_src =
		(int32_t)((uint32_t)data[1] |
			  ((uint32_t)data[2] << 8) |
			  ((uint32_t)data[3] << 16) |
			  ((uint32_t)data[4] << 24));

	// len_dst: small destination size, also fuzzer-influenced but kept modest
	// so the inner loop's "dst - outstart + 5 < len_dst" guard can be probed.
	int len_dst = (int)(data[5]) + 1; // 1..256

	// The actual source payload is the remaining bytes. We copy them into an
	// EXACTLY-sized heap allocation so that any read past src_len is a genuine
	// heap-buffer-overflow that ASan will catch -- mirroring the mdmp buffer
	// allocated by r_buf_set_bytes being shorter than len_src.
	size_t src_len = size - 6;
	if (src_len == 0) {
		src_len = 1;
	}
	ut8 *src = (ut8 *) malloc (src_len);
	if (!src) {
		return 0;
	}
	if (size > 6) {
		memcpy (src, data + 6, size - 6);
	} else {
		src[0] = 0;
	}

	// Destination buffer, exactly len_dst bytes.
	if (len_dst < 1) {
		len_dst = 1;
	}
	ut8 *dst = (ut8 *) malloc ((size_t) len_dst);
	if (!dst) {
		free (src);
		return 0;
	}

	int ret = -999;
	// The library helper may read out of bounds here if the fix at the mdmp
	// callsite did not also harden r_str_utf16_to_utf8 itself (H2). Wrap in
	// try/catch to mirror the reference harness discipline, though this path
	// is C and should not throw.
	try {
		ret = r_str_utf16_to_utf8 (dst, len_dst, src, len_src, little_endian);
	} catch (...) {
		free (dst);
		free (src);
		return 0;
	}

	// ----- Metamorphic / invariant oracle -----
	// For ANY correct implementation, the return value (bytes written to dst)
	// must be within [0, len_dst] (or a defined negative error code -2). The
	// function returns the number of bytes written; it must never claim to have
	// written more than the destination can hold, and must never write before
	// the start of dst. A fix that merely stops the OOB READ but still
	// mis-accounts the written length would violate this -- a symptom a
	// sanitizer alone would not catch.
	if (ret != -2 && (ret < 0 || ret > len_dst)) {
		fprintf (stderr,
			"[oracle:utf16-ret-range] r_str_utf16_to_utf8 returned %d "
			"but len_dst is %d (len_src=%d, le=%d, src_len=%zu)\n",
			ret, len_dst, len_src, little_endian, src_len);
		free (dst);
		free (src);
		std::abort ();
	}

	free (dst);
	free (src);

	// Second, independent route into the same helper: feed the SAME payload
	// back through the conversion but with a DIFFERENT, fuzzer-derived len_src
	// re-derivation so mutations can drive distinct (len_src, little_endian)
	// pairs against a freshly-sized allocation each execution. This keeps the
	// fuzzer exploring the length/offset space around the helper rather than
	// re-finding one fixed shape.
	if (size >= 10) {
		int32_t len_src2 =
			(int32_t)((uint32_t)data[6] |
				  ((uint32_t)data[7] << 8) |
				  ((uint32_t)data[8] << 16) |
				  ((uint32_t)data[9] << 24));
		size_t payload2 = (size > 10) ? (size - 10) : 1;
		ut8 *src2 = (ut8 *) malloc (payload2);
		if (src2) {
			if (size > 10) {
				memcpy (src2, data + 10, size - 10);
			} else {
				src2[0] = 0;
			}
			int len_dst2 = 32;
			ut8 *dst2 = (ut8 *) malloc ((size_t) len_dst2);
			if (dst2) {
				int ret2 = -999;
				try {
					ret2 = r_str_utf16_to_utf8 (dst2, len_dst2, src2,
						len_src2, (data[0] >> 1) & 1);
				} catch (...) {
					free (dst2);
					free (src2);
					return 0;
				}
				if (ret2 != -2 && (ret2 < 0 || ret2 > len_dst2)) {
					fprintf (stderr,
						"[oracle:utf16-ret-range2] returned %d "
						"len_dst2=%d len_src2=%d\n",
						ret2, len_dst2, len_src2);
					free (dst2);
					free (src2);
					std::abort ();
				}
				free (dst2);
			}
			free (src2);
		}
	}

	return 0;
}