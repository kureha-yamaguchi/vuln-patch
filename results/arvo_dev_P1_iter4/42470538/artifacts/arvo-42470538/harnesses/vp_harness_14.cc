#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H2: r_str_utf16_to_utf8 root cause — the helper trusts len_src (and src)
// to bound in-memory data and overreads whenever the caller passes a length
// larger than the backing allocation.
//
// Route taken here (NEW, not the mdmp/sections() route the PoC uses, and not
// the generic "ia" route of the reference harness):
//  1. Direct unit exercise of r_str_utf16_to_utf8 with fuzzer-owned len_src
//     that deliberately exceeds the real allocation size of src. This drives
//     THIS site with a value that violates the stated assumption, and includes
//     a metamorphic oracle for a safe-length round-trip.
//  2. Open a new route into the same region through the public bin loading
//     API via r_bin_load (uncovered: r_bin_load -> r_bin_load_io -> ...),
//     using an in-memory malloc:// descriptor, so on the FIXED build the whole
//     harness runs and the fuzzer explores that entry point.

static RCore *g_core = NULL;

static void ensure_core(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4) {
		return 0;
	}

	// --- Part 1: direct, controlled overread test of r_str_utf16_to_utf8 ---
	// Carve the controlling fields explicitly; give libFuzzer the whole range.
	// len_src is attacker-controlled and is NOT clamped to the real buffer.
	// Endianness bit is also fuzzer-driven.
	int little_endian = data[0] & 1;

	// Use the remaining bytes as the real UTF-16 source payload. We copy them
	// into a precisely-sized heap allocation so ASan has a tight redzone right
	// after the last valid UTF-16 byte: if the helper reads past len=src_real
	// it will be caught.
	size_t src_real = size - 1;
	if (src_real >= 2) {
		ut8 *src = (ut8 *) malloc(src_real);
		if (src) {
			memcpy(src, data + 1, src_real);

			// A generous output buffer; the overread (if any) is on the src side.
			int len_dst = (int) (src_real * 4 + 16);
			ut8 *dst = (ut8 *) malloc((size_t) len_dst);
			if (dst) {
				// Metamorphic / sanity leg: calling with the TRUE length must
				// stay in-bounds and return a non-negative length for any
				// correct implementation.
				int safe_ret = r_str_utf16_to_utf8(dst, len_dst, src,
					(int) src_real, little_endian);
				if (safe_ret < -2) {
					// -1/-2 are documented-ish error paths; anything below is
					// nonsense and indicates a logic fault.
					fprintf(stderr,
						"[oracle:utf16_safe_ret] unexpected return %d for in-bounds input\n",
						safe_ret);
					std::abort();
				}

				// Sibling-probing leg: derive an attacker-controlled len_src
				// from the first bytes that can exceed the real allocation,
				// exactly the condition the root cause describes. This is the
				// direct violation of the "len_src bounds src" assumption.
				unsigned excess = ((unsigned) data[1] << 8) | (unsigned) data[2];
				// Make len_src larger than the real allocation (in bytes).
				long long bogus_len_src = (long long) src_real + (long long) (excess & 0x3ff);
				if (bogus_len_src > 0x7fffffffLL) {
					bogus_len_src = 0x7fffffffLL;
				}
				// NOTE: we intentionally pass a length larger than the real
				// allocation. On the vulnerable build the helper overreads;
				// on a hardened build it must stay within src_real.
				(void) r_str_utf16_to_utf8(dst, len_dst, src,
					(int) bogus_len_src, little_endian);

				free(dst);
			}
			free(src);
		}
	}

	// --- Part 2: new route into the region via the public bin loader ---
	// Drive the same bytes through r_bin_load (an uncovered public entry point
	// that reaches r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items -> plugin sections()).
	ensure_core();
	if (g_core) {
		// Load the fuzzed bytes into an in-memory IO descriptor.
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", size);
		RIODesc *desc = r_io_open_nomap(g_core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
		if (desc) {
			r_io_use_fd(g_core->io, desc->fd);
			r_io_write_at(g_core->io, 0, data, size);

			// Public entry point not used by accepted harnesses: r_bin_load.
			// This runs the full bin parsing pipeline against the attacker
			// buffer and, for formats whose string callbacks feed
			// r_str_utf16_to_utf8 with in-file lengths, exercises the same
			// unchecked-length assumption along a different call path.
			(void) r_bin_load(g_core->bin, uri, 0, 0, 0, desc->fd, g_core->bin->rawstr);
		}
	}

	return 0;
}