#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Minimal MINIDUMP_HEADER layout (little-endian):
//   ut32 Signature   = 'MDMP' = 0x504d444d
//   ut32 Version
//   ut32 NumberOfStreams
//   ut32 StreamDirectoryRva
//   ut32 CheckSum
//   ut32 TimeDateStamp
//   ut64 Flags
// Each MINIDUMP_DIRECTORY entry:
//   ut32 StreamType
//   ut32 DataSize (Location.DataSize)
//   ut32 Rva      (Location.Rva)

static void wr32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need enough bytes to carve the controlling fields.
	if (size < 24) {
		return 0;
	}

	// --- Carve controlling fields from the fuzz bytes. ---
	// These are the file-controlled RVA/size fields that drive the
	// out-of-range UTF-16 read in mdmp sections() -> r_str_utf16_to_utf8.
	// Hand the fuzzer the whole range; do NOT clamp to anything "safe".
	uint32_t number_of_streams = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8);
	if (number_of_streams == 0) {
		number_of_streams = 1;
	}
	if (number_of_streams > 64) {
		number_of_streams = 64; // keep per-input work bounded
	}
	uint32_t stream_type     = ((uint32_t)data[2]) | ((uint32_t)data[3] << 8) |
	                           ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);
	uint32_t stream_datasize = ((uint32_t)data[6]) | ((uint32_t)data[7] << 8) |
	                           ((uint32_t)data[8] << 16) | ((uint32_t)data[9] << 24);
	uint32_t stream_rva      = ((uint32_t)data[10]) | ((uint32_t)data[11] << 8) |
	                           ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

	// --- Build the minidump container in-harness. ---
	// Fixed header + splice fuzz-controlled directory entries, then append
	// the remaining fuzz bytes as the raw stream payload region. The
	// MDMP magic selects bin_mdmp; the directory entries carry the
	// (possibly out-of-range) RVA/size fields into sections().
	const size_t header_sz = 32;
	const size_t dir_entry_sz = 12;
	const size_t dir_off = header_sz;
	const size_t dir_sz = (size_t)number_of_streams * dir_entry_sz;
	const uint8_t *payload = data + 14;
	const size_t payload_sz = size - 14;
	const size_t total = dir_off + dir_sz + payload_sz;

	uint8_t *buf = (uint8_t *)calloc(1, total ? total : 1);
	if (!buf) {
		return 0;
	}

	// Header
	wr32(buf + 0, 0x504d444d);           // 'MDMP'
	wr32(buf + 4, 0x0000a793);           // version (as in PoC first bytes)
	wr32(buf + 8, number_of_streams);    // NumberOfStreams
	wr32(buf + 12, (uint32_t)dir_off);   // StreamDirectoryRva
	wr32(buf + 16, 0);                   // CheckSum
	wr32(buf + 20, 0);                   // TimeDateStamp
	wr32(buf + 24, 0);                   // Flags (low)
	wr32(buf + 28, 0);                   // Flags (high)

	// Directory entries. First entry carries the fuzz-controlled
	// type/size/rva; the rest echo the payload bytes so mutation can
	// reach them too.
	for (uint32_t i = 0; i < number_of_streams; i++) {
		uint8_t *e = buf + dir_off + (size_t)i * dir_entry_sz;
		if (i == 0) {
			wr32(e + 0, stream_type);
			wr32(e + 4, stream_datasize);
			wr32(e + 8, stream_rva);
		} else {
			// Derive from payload so the fuzzer can vary subsequent
			// directory entries, each with its own RVA/size that may
			// overrun the allocated buffer.
			size_t base = ((size_t)i * 7) % (payload_sz ? payload_sz : 1);
			uint32_t t = stream_type + i;
			uint32_t ds = stream_datasize ^ (uint32_t)base;
			uint32_t rv = stream_rva + (uint32_t)(base << 2);
			wr32(e + 0, t);
			wr32(e + 4, ds);
			wr32(e + 8, rv);
		}
	}

	// Remaining fuzz bytes as the stream payload region.
	if (payload_sz) {
		memcpy(buf + dir_off + dir_sz, payload, payload_sz);
	}

	// --- Drive the NEW route: r_bin_load() directly. ---
	// This public entry point reaches r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
	// -> mdmp sections() -> r_str_utf16_to_utf8, without going through the
	// cmd_open_bin / "oba" route the recorded PoC and reference harness use.
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	// Put the crafted minidump into an in-memory RIO file.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total ? total : 1);
	r_core_cmdf(core, "o %s", uri);
	r_io_write_at(core->io, 0, buf, total);

	int fd = r_io_fd_get_current(core->io);

	// NEW public entry point not called by any accepted harness.
	// r_bin_load(bin, file, baseaddr, loadaddr, xtr_idx, fd, rawstr)
	r_bin_load(core->bin, uri, 0, 0, 0, fd, 0);

	// Also drive the info/sections dump so plugin callbacks (sections,
	// strings) actually run on the parsed object along this route.
	r_core_cmd0(core, ".is*");
	r_core_cmd0(core, "ia");

	r_core_free(core);
	free(buf);
	return 0;
}