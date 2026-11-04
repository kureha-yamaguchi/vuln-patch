#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build an MDMP container in-harness so the mdmp plugin is selected and its
// section/memory parsing (r_bin_mdmp_get_srwx and friends) runs. We splice the
// fuzzer-owned bytes into the stream-directory / descriptor fields so the
// descriptor RVAs and counts are attacker-controlled and may point past the
// end of the r_buf_set_bytes-allocated buffer.
//
// MDMP header layout (MINIDUMP_HEADER):
//   u32 Signature  = 'MDMP' (0x504d444d)
//   u32 Version
//   u32 NumberOfStreams
//   u32 StreamDirectoryRva
//   u32 Checksum
//   u32 TimeDateStamp
//   u64 Flags
//
// We keep the magic/version fixed so the plugin takes the mdmp branch, then
// let the fuzzer own the stream count / directory RVA and the raw payload so
// its mutations drive descriptor offsets/counts out of bounds.

static inline void wr32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	// ---- Route A: anchor. Feed the PoC bytes EXACTLY as the reference
	// harness does, so the seeded PoC still reaches the known crash site. ----
	{
		RCore *r = r_core_new ();
		if (r) {
			r_core_cmdf (r, "o malloc://%d", (int) size);
			r_io_write_at (r->io, 0, data, size);
			r_core_cmd0 (r, "oba 0");
			// Drive a NEW route BEFORE the plain string conversion path has
			// a chance to be the only thing exercised: force a rebase which
			// re-enters r_bin_object_set_items -> plugin sections/mem/srwx.
			r_core_cmd0 (r, "obr 0x1000");   // r_core_bin_rebase
			r_core_cmd0 (r, "ia");
			r_core_free (r);
		}
	}

	// ---- Route B: synthesize an MDMP container with fuzzer-owned stream
	// directory fields and drive it through a DIFFERENT public entry point
	// (r_core_cmd_str_pipe + obr rebase) so the mdmp memory/section parsers
	// (r_bin_mdmp_get_srwx / r_bin_mdmp_get_mem_info) walk file-controlled
	// record offsets against the r_buf_set_bytes buffer. ----
	if (size >= 8) {
		// Minimum header is 32 bytes; build a buffer: [32B header][payload].
		size_t hdr = 32;
		size_t total = hdr + size;
		uint8_t *buf = (uint8_t *) malloc (total);
		if (buf) {
			memset (buf, 0, hdr);
			// Fixed MDMP signature + version so the plugin selects mdmp.
			wr32 (buf + 0, 0x504d444d);           // 'MDMP'
			// Version: let the fuzzer own low bytes, keep it plausible.
			uint32_t ver = 0x0000a793u ^ ((uint32_t) data[0] << 16);
			wr32 (buf + 4, ver);
			// NumberOfStreams: fuzzer-owned (attacker controls stream count).
			uint32_t nstreams = ((uint32_t) data[0])
				| ((uint32_t) data[1] << 8);
			wr32 (buf + 8, nstreams);
			// StreamDirectoryRva: fuzzer-owned (may point past EOF).
			uint32_t dirrva = ((uint32_t) data[2])
				| ((uint32_t) data[3] << 8)
				| ((uint32_t) data[4] << 16)
				| ((uint32_t) data[5] << 24);
			wr32 (buf + 12, dirrva);
			// Checksum / TimeDateStamp / Flags left for the fuzzed payload
			// to overlap via the appended region.
			wr32 (buf + 16, (uint32_t) data[6]);
			wr32 (buf + 20, (uint32_t) data[7]);
			// Append the raw fuzz bytes as the stream directory + record area.
			memcpy (buf + hdr, data, size);

			RCore *r = r_core_new ();
			if (r) {
				r_core_cmdf (r, "o malloc://%d", (int) total);
				r_io_write_at (r->io, 0, buf, total);
				// Load the bin from the current fd -> r_bin_load_io ->
				// r_bin_object_new -> r_bin_object_set_items -> mdmp sections,
				// which exercises the memory descriptor walkers.
				r_core_cmd0 (r, "oba 0");
				// NEW route function: r_core_cmd_str_pipe returns a string
				// result, forcing the full section/info walk to completion.
				char *out = r_core_cmd_str_pipe (r, "iS");
				free (out);
				// Rebase to force a second pass through set_items.
				r_core_cmd0 (r, "obr 0x4000");
				r_core_cmd0 (r, "iM");   // mem info path
				r_core_free (r);
			}
			free (buf);
		}
	}

	return 0;
}