#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: r_str_utf16_to_utf8 (libr/util/str.c)
//
// Root cause: r_str_utf16_to_utf8 trusts len_src and dereferences src up to
// len_src bytes without validating that src+len_src stays inside a real
// allocation. Any caller passing an over-long len_src trips the same OOB read.
//
// This harness takes the most DIRECT route to the helper: it allocates a small
// buffer sized from the fuzz bytes and calls r_str_utf16_to_utf8 with a len_src
// that the fuzzer controls (and that may run far past the real end of the
// buffer). It also exercises little_endian both ways and a destination buffer
// whose size is independently controlled, so the fuzzer can explore the
// surrogate/trailing-byte branches as well as the main loop.
//
// r_str_utf16_to_utf8 is a plain R_API function declared in r_util; no RCore
// setup is needed for the direct path. We do NOT re-implement it — we call the
// real public API.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few control bytes plus some payload.
	if (size < 8) {
		return 0;
	}

	// Carve controlling fields from the first bytes. Give the fuzzer the whole
	// range for len_src and the little_endian flag — do NOT clamp len_src to a
	// safe value; that over-long length is exactly the assumption we violate.
	const uint8_t *p = data;

	// 16-bit len_src supplied by the fuzzer, signed int in the API. This can be
	// much larger than the actual source buffer we allocate below.
	int len_src = (int)((uint32_t)p[0] | ((uint32_t)p[1] << 8));
	// Optionally extend len_src with a third byte so it can exceed 16 bits.
	len_src |= ((int)p[2] << 16);

	int little_endian = p[3] & 1;

	// Destination buffer length, also fuzzer-controlled.
	int len_dst = (int)((uint32_t)p[4] | ((uint32_t)p[5] << 8));

	// Size of the REAL source allocation, derived from a byte but kept small so
	// an over-long len_src reads past it (the OOB condition we want to probe).
	size_t src_real = (size_t)p[6];
	size_t off = 7;
	size_t avail = size - off;
	if (src_real > avail) {
		src_real = avail;
	}
	// Allow a zero-length real source too (len_src still large).

	// Allocate exactly src_real bytes so ASan has a tight redzone right after
	// the end: any read beyond src_real is caught.
	ut8 *src = (ut8 *) malloc (src_real ? src_real : 1);
	if (!src) {
		return 0;
	}
	if (src_real) {
		memcpy (src, data + off, src_real);
	}

	// Destination: clamp the allocation to a sane cap so we don't OOM, but keep
	// len_dst (the value handed to the API) unconstrained so the loop's
	// termination logic is exercised against a possibly-mismatched size.
	int dst_alloc = len_dst;
	if (dst_alloc < 0) {
		dst_alloc = 0;
	}
	if (dst_alloc > 1 << 20) {
		dst_alloc = 1 << 20;
	}
	ut8 *dst = (ut8 *) malloc ((size_t)(dst_alloc ? dst_alloc : 1));
	if (!dst) {
		free (src);
		return 0;
	}

	// Hand the fuzzer-controlled len_src straight to the helper. If len_src is
	// larger than src_real, the main loop (which walks in += ... until
	// src + len_src/2) will read past the end of the tight allocation, exposing
	// the same unchecked-length root cause from a non-mdmp caller.
	//
	// Note: we intentionally pass the real dst_alloc as len_dst here so the
	// output never overflows — the bug under study is on the SOURCE side.
	(void) r_str_utf16_to_utf8 (dst, dst_alloc, src, len_src, little_endian);

	// Second route around the anchor: flip endianness so the non-LE byte path
	// (which reads *tmp and tmp[1] per code unit) is exercised too.
	(void) r_str_utf16_to_utf8 (dst, dst_alloc, src, len_src, little_endian ^ 1);

	free (dst);
	free (src);
	return 0;
}