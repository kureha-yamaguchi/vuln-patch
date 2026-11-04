#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5 route: drive an mdmp container into the bin loader via a DIFFERENT
// public entry point than the accepted set uses. The accepted harnesses
// reach the region through `o malloc://` + `oba` (r_core_cmdf path) or via
// r_bin_load / r_bin_load_as. This harness instead opens the buffer with
// r_core_file_open() (public entry point, calls r_core_cmd internally) and
// then loads bin via r_core_bin_load() -- neither of which is in the covered
// set. We also add a metamorphic oracle around r_str_utf16_to_utf8 so an
// incomplete fix that only suppresses the mdmp callsite symptom is still
// caught.

static void init_once() {
	static int done = 0;
	if (!done) {
		done = 1;
	}
}

// Minimal MDMP header so the mdmp plugin's check_bytes selects this plugin
// and the file-controlled stream directory drives sections()/get_srwx into
// the same r_str_utf16_to_utf8 OOB region. Magic "MDMP" + version word.
// We splice fuzz bytes into the stream count / RVA fields so libFuzzer owns
// the descriptor offsets that get_srwx and sections walk.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_once();

	// Build an MDMP container in-harness: fixed magic/version header, then
	// splice the fuzz bytes into the stream directory fields so the fuzzer
	// starts inside the mdmp dialect. The recorded PoC already begins with
	// "MDMP" + version, so passing (data,size) straight through keeps the
	// PoC a valid seed; we only prepend a synthetic header when the input
	// does not already look like an mdmp so that mutations stay in-dialect.
	ut8 *buf = NULL;
	size_t blen = 0;

	if (size >= 4 && data[0] == 'M' && data[1] == 'D' && data[2] == 'M' && data[3] == 'P') {
		// Pass the PoC / mutated mdmp bytes through unchanged.
		blen = size;
		buf = (ut8 *)malloc(blen ? blen : 1);
		if (!buf) {
			return 0;
		}
		memcpy(buf, data, blen);
	} else {
		// Synthesize a minimal MDMP header, then splice fuzz bytes into the
		// stream-directory region so the descriptor RVAs/counts are
		// attacker-controlled (get_srwx / sections will index with them).
		// MINIDUMP_HEADER layout: Signature(4) Version(4) NumberOfStreams(4)
		// StreamDirectoryRva(4) CheckSum(4) TimeDateStamp(4) Flags(8) = 32
		const size_t HDR = 32;
		blen = HDR + size;
		buf = (ut8 *)malloc(blen ? blen : 1);
		if (!buf) {
			return 0;
		}
		memset(buf, 0, HDR);
		memcpy(buf, "MDMP", 4);
		buf[4] = 0x93; buf[5] = 0xa7; // version low word (as in PoC)
		buf[6] = 0x08; buf[7] = 0x7f; // version high word
		// NumberOfStreams and StreamDirectoryRva taken from fuzz bytes so
		// the fuzzer owns the descriptor count/offset fields explicitly.
		if (size >= 4) {
			memcpy(buf + 8, data, 4);   // NumberOfStreams
		}
		if (size >= 8) {
			memcpy(buf + 12, data + 4, 4); // StreamDirectoryRva
		}
		memcpy(buf + HDR, data, size);
	}

	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	// NEW ROUTE: open the buffer via r_core_file_open (public entry point,
	// not called by any accepted harness) instead of the `o malloc://`
	// r_core_cmdf path the accepted set uses.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", blen ? blen : 1);

	RCoreFile *cf = NULL;
	try {
		cf = r_core_file_open(core, uri, R_IO_READ | R_IO_WRITE, 0);
	} catch (...) {
		r_core_free(core);
		free(buf);
		return 0;
	}
	if (!cf) {
		r_core_free(core);
		free(buf);
		return 0;
	}

	// Write the synthesized/mutated mdmp bytes into the opened descriptor.
	try {
		int fd = r_io_fd_get_current(core->io);
		if (fd >= 0) {
			r_io_use_fd(core->io, fd);
		}
		r_io_write_at(core->io, 0, buf, (int)(blen ? blen : 1));
	} catch (...) {
		r_core_free(core);
		free(buf);
		return 0;
	}

	// NEW ROUTE continued: drive the bin load via r_core_bin_load()
	// (public entry point, not in the covered-function set) rather than
	// r_bin_load / r_bin_load_as / the `oba` command. This reaches
	// r_bin_object_set_items -> cp->sections / cp->mem for the mdmp
	// plugin, walking the file-controlled srwx/memory descriptors.
	try {
		r_core_bin_load(core, uri, 0);
	} catch (...) {
		r_core_free(core);
		free(buf);
		return 0;
	}

	// METAMORPHIC ORACLE around the faulting helper, using only buffer
	// memory we own (never past our allocation). A correct
	// r_str_utf16_to_utf8 must never report more decoded bytes than the
	// destination buffer can hold, and converting a prefix of the source
	// must never produce MORE output than converting the whole source.
	// This catches a fix that suppresses the mdmp OOB symptom but leaves
	// the helper's length arithmetic wrong.
	if (size >= 4) {
		int cap = 256;
		ut8 dst[256];
		ut8 dst2[256];
		int src_len = (int)(size > 64 ? 64 : size);
		int r_full = -1, r_half = -1;
		try {
			r_full = r_str_utf16_to_utf8(dst, cap, (const ut8 *)data, src_len, 1);
			int half = src_len / 2;
			if (half < 0) {
				half = 0;
			}
			r_half = r_str_utf16_to_utf8(dst2, cap, (const ut8 *)data, half, 1);
		} catch (...) {
			r_core_free(core);
			free(buf);
			return 0;
		}
		if (r_full >= 0) {
			if (r_full > cap) {
				fprintf(stderr, "[oracle:utf16_overflow] reported %d > dst cap %d\n", r_full, cap);
				std::abort();
			}
			if (r_half >= 0 && r_half > r_full) {
				fprintf(stderr, "[oracle:utf16_monotone] half-src %d produced more than full-src %d\n", r_half, r_full);
				std::abort();
			}
		}
	}

	r_core_free(core);
	free(buf);
	return 0;
}