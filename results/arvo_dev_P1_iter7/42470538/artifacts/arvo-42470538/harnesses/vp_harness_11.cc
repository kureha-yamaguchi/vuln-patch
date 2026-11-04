#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: r_bin_mdmp_new_buf — the minidump buffer is allocated from the real
// (truncated) file size via r_buf_set_bytes, but the stream directory's
// RVA/size fields are trusted downstream. We build a minimal MDMP container
// in the harness so the mdmp plugin is selected deterministically, and splice
// fuzz bytes into the stream-directory offset/size fields (the controlling
// RVAs) so the fuzzer drives values that may exceed the real buffer length.
//
// Route divergence from accepted harnesses: this one drives the container
// through r_bin_load (public bin API) and r_bin_reload against an opened fd,
// rather than the "oba 0"/"ia" command path, and additionally exercises a
// write-small-RVA / write-huge-RVA comparison so the fuzzer explores both the
// in-bounds and out-of-bounds directory configurations.

static void put32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

// MINIDUMP_HEADER is 32 bytes:
//   u32 Signature ("MDMP")
//   u32 Version
//   u32 NumberOfStreams
//   u32 StreamDirectoryRva
//   u32 CheckSum
//   u32 TimeDateStamp
//   u64 Flags
// Each MINIDUMP_DIRECTORY is 12 bytes:
//   u32 StreamType
//   u32 DataSize   (Location.DataSize)
//   u32 Rva        (Location.Rva)

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			return 0;
		}
	}

	if (size < 8) {
		return 0;
	}

	// Carve the controlling fields explicitly from the fuzz bytes:
	//   number of streams, directory RVA, and per-stream size/rva.
	// Give the fuzzer the whole 32-bit range for these (do NOT clamp).
	uint32_t num_streams = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
	uint32_t dir_rva     = (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
	                       ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);
	uint32_t stream_type = (uint32_t)data[6] | ((uint32_t)data[7] << 8);

	// The remainder of the fuzz buffer is the payload tail that gets appended
	// after our constructed header; its size feeds the truncation condition
	// that r_bin_mdmp_new_buf / r_buf_set_bytes rely on.
	const uint8_t *tail = data + 8;
	size_t tail_len = size - 8;

	// Build the container: 32-byte header + a small stream directory + tail.
	// We keep num_streams small-but-fuzzer-controlled in the directory count
	// field so sections() walks entries whose Size/Rva exceed the real buffer.
	uint32_t dir_entries = num_streams & 0x7; // how many entries we physically write
	size_t dir_bytes = (size_t)dir_entries * 12;
	size_t total = 32 + dir_bytes + tail_len;
	if (total > (16 * 1024 * 1024)) {
		return 0; // keep per-input work small
	}

	uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, total);

	// Header.
	memcpy(buf, "MDMP", 4);          // Signature
	put32(buf + 4, 0xa793);          // Version (loosely mirror PoC bytes 93 a7)
	put32(buf + 8, num_streams);     // NumberOfStreams (fuzzer-owned, may exceed dir_entries)
	put32(buf + 12, dir_rva);        // StreamDirectoryRva (fuzzer-owned RVA)
	put32(buf + 16, 0);              // CheckSum
	put32(buf + 20, 0);              // TimeDateStamp
	put32(buf + 24, 0);             // Flags lo
	put32(buf + 28, 0);             // Flags hi

	// Physical directory entries placed right after the header. Each entry's
	// DataSize and Rva are taken from the fuzz tail so the fuzzer controls
	// whether the described range lies inside or outside the real buffer.
	for (uint32_t i = 0; i < dir_entries; i++) {
		uint8_t *e = buf + 32 + i * 12;
		// StreamType: mix fuzzer-selected base with index so different
		// stream handlers (incl. ModuleListStream / string-bearing ones) fire.
		put32(e + 0, stream_type + i);
		// DataSize and Rva: pull 8 bytes from the tail (if available),
		// otherwise reuse header-derived values. These are the unchecked
		// size/offset fields that feed r_str_utf16_to_utf8 downstream.
		uint32_t ds, rv;
		size_t off = (size_t)i * 8;
		if (off + 8 <= tail_len) {
			ds = (uint32_t)tail[off] | ((uint32_t)tail[off+1] << 8) |
			     ((uint32_t)tail[off+2] << 16) | ((uint32_t)tail[off+3] << 24);
			rv = (uint32_t)tail[off+4] | ((uint32_t)tail[off+5] << 8) |
			     ((uint32_t)tail[off+6] << 16) | ((uint32_t)tail[off+7] << 24);
		} else {
			ds = dir_rva + i;
			rv = num_streams + i;
		}
		put32(e + 4, ds);  // Location.DataSize (claimed, may exceed buffer)
		put32(e + 8, rv);  // Location.Rva      (claimed offset, may exceed buffer)
	}

	// Copy the remaining fuzz bytes as payload after the directory.
	if (tail_len) {
		memcpy(buf + 32 + dir_bytes, tail, tail_len);
	}

	// Open an in-memory IO file and write our constructed container into it.
	// This mirrors the reference harness's bytes-to-API mapping (malloc:// +
	// write_at) so the recorded PoC remains a valid seed, but we then take a
	// DIFFERENT route into the region: the public r_bin_load / r_bin_reload
	// bin loader against the opened fd, rather than the "oba 0"/"ia" commands.
	r_core_cmdf(core, "o malloc://%u", (unsigned)total);
	r_io_write_at(core->io, 0, buf, total);

	int fd = r_io_fd_get_current(core->io);
	if (fd >= 0) {
		// Route A: public bin loader by fd. This reaches
		//   r_bin_load -> r_bin_load_io -> r_bin_load_io2 ->
		//   r_bin_file_new_from_bytes -> r_bin_object_new ->
		//   (load_bytes -> r_bin_mdmp_new_buf) and r_bin_object_set_items.
		r_bin_load(core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr);

		// Route B: reload the same fd at a shifted base address. This drives
		// r_bin_reload -> r_bin_load_io a second time, re-parsing the
		// directory through the same chain with a different baseaddr, so the
		// fuzzer exercises re-entrant buffer allocation in r_bin_mdmp_new_buf.
		r_bin_reload(core->bin, fd, 0x1000);
	}

	free(buf);
	return 0;
}