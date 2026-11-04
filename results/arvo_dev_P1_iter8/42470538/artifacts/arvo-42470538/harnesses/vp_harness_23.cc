#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// MDMP constants
// Signature "MDMP" = 0x504D444D, version low 0xA793
#define MDMP_MAGIC 0x504d444d
#define MINIDUMP_MEMORY_INFO_LIST_STREAM 16   /* MemoryInfoListStream */
#define MINIDUMP_MEMORY64_LIST_STREAM    9    /* Memory64ListStream   */
#define MINIDUMP_MODULE_LIST_STREAM      4

// Build an MDMP container where the MemoryInfoList stream directory entry
// points at a record array whose counts/offsets are attacker-controlled.
// The harness emits fixed header/version bytes so the mdmp plugin selects
// this dialect, and splices fuzz-controlled bytes into the fields that
// drive r_bin_mdmp_get_mem_info's buffer indexing.

static void put32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put64(uint8_t *p, uint64_t v) {
	put32(p, (uint32_t)(v & 0xffffffffULL));
	put32(p + 4, (uint32_t)(v >> 32));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a minimum to carve the controlling fields.
	if (size < 32) {
		return 0;
	}

	// --- carve controlling fields from the fuzz bytes (give fuzzer full range) ---
	// These drive the MemoryInfoList stream the library walks.
	uint32_t n_entries   = (uint32_t)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24));
	uint32_t rva_off     = (uint32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24));
	uint32_t size_of_hdr = (uint32_t)(data[8] | (data[9] << 8));
	uint32_t size_of_ent = (uint32_t)(data[10] | (data[11] << 8));
	uint32_t stream_type = (uint32_t)(data[12] | (data[13] << 8));
	// Let the fuzzer occasionally select sibling stream types too.
	uint32_t sel = data[14] & 3;

	// Payload is the rest of the fuzz bytes, spliced into the record region.
	const uint8_t *payload = data + 16;
	size_t payload_sz = size - 16;

	// --- assemble an MDMP file in memory ---
	// Layout:
	//   [0x00] MINIDUMP_HEADER (32 bytes)
	//   [0x20] stream directory (2 entries * 12 bytes)
	//   [0x38] MemoryInfoList stream header + records (fuzz-controlled)
	const uint32_t hdr_sz = 32;
	const uint32_t n_streams = 2;
	const uint32_t dir_off = hdr_sz;
	const uint32_t dir_sz = n_streams * 12;
	const uint32_t stream_off = dir_off + dir_sz;

	// Keep total file bounded so the fuzzer stays fast.
	size_t body_sz = payload_sz;
	if (body_sz > 4096) {
		body_sz = 4096;
	}

	size_t total = stream_off + body_sz + 64;
	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return 0;
	}

	// MINIDUMP_HEADER
	put32(buf + 0, MDMP_MAGIC);        // Signature
	put32(buf + 4, 0xA793);            // Version (low 16 bits) + impl
	put32(buf + 8, n_streams);         // NumberOfStreams
	put32(buf + 12, dir_off);          // StreamDirectoryRva
	put32(buf + 16, 0);                // CheckSum
	put32(buf + 20, 0);                // TimeDateStamp
	put64(buf + 24, 0);                // Flags

	// Which stream type to primarily exercise this run.
	uint32_t primary = MINIDUMP_MEMORY_INFO_LIST_STREAM;
	if (sel == 1) {
		primary = MINIDUMP_MEMORY64_LIST_STREAM;
	} else if (sel == 2) {
		primary = MINIDUMP_MODULE_LIST_STREAM;
	} else if (sel == 3 && stream_type != 0) {
		primary = stream_type & 0xffff; // fully fuzzer-chosen
	}

	// Directory entry 0: the primary (fuzz-controlled) stream.
	// MINIDUMP_DIRECTORY: StreamType(4), Location{ DataSize(4), Rva(4) }
	put32(buf + dir_off + 0, primary);
	put32(buf + dir_off + 4, body_sz); // DataSize (the plugin may trust this)
	put32(buf + dir_off + 8, stream_off);

	// Directory entry 1: a second stream that overlaps / points out of range,
	// so the parser's offset assumptions are stressed from another angle.
	put32(buf + dir_off + 12 + 0, MINIDUMP_MEMORY_INFO_LIST_STREAM);
	put32(buf + dir_off + 12 + 4, (uint32_t)total); // DataSize >= file size
	put32(buf + dir_off + 12 + 8, stream_off);

	// MemoryInfoList stream header the library reads at stream_off:
	//   SizeOfHeader(4), SizeOfEntry(4), NumberOfEntries(8)
	// All fuzzer-controlled so NumberOfEntries/offsets can exceed the buffer.
	put32(buf + stream_off + 0, size_of_hdr);
	put32(buf + stream_off + 4, size_of_ent);
	put64(buf + stream_off + 8, (uint64_t)n_entries);

	// Splice the remaining fuzz payload as the record array.
	size_t rec_off = stream_off + 16;
	if (rec_off < total) {
		size_t cpy = body_sz;
		if (rec_off + cpy > total) {
			cpy = total - rec_off;
		}
		if (cpy > payload_sz) {
			cpy = payload_sz;
		}
		if (cpy) {
			memcpy(buf + rec_off, payload, cpy);
		}
	}

	// Also let the fuzzer poke an RVA field inside the records that the
	// Memory64List path dereferences.
	if (rva_off % 7 == 0 && rec_off + 8 <= total) {
		put32(buf + rec_off, rva_off);
	}

	// --- drive the library through the loader, then through a NEW route ---
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	// Map the crafted buffer in memory (same bytes->API mapping as the
	// reference harness: raw bytes written into a malloc:// io).
	r_core_cmdf(core, "o malloc://%d", (int)total);
	r_io_write_at(core->io, 0, buf, total);

	// Anchor: load the binary object (reaches the mdmp plugin, which parses
	// the MemoryInfoList stream via r_bin_mdmp_get_mem_info / mem()).
	r_core_cmd0(core, "oba 0");

	// NEW ROUTE: exercise r_core_bin_rebase, which calls
	// r_bin_object_set_items along a path the reference 'oba'/'ia' harness
	// never uses (the 'obr' command). This re-drives the same parsed state
	// (sections/mem/maps callbacks) through a different caller.
	r_core_cmd0(core, "obr 0x1000");

	// Also walk mem/maps/sections printers so the mdmp mem_info accessors run.
	r_core_cmd0(core, "iM");   // memory maps
	r_core_cmd0(core, "iS");   // sections
	r_core_cmd0(core, "ia");   // all-info (also used by reference, keeps seed valid)

	// Reload path: another distinct loader entry (r_bin_reload) that re-walks
	// the same streams, stressing the offset/count assumptions again.
	{
		RIODesc *d = r_io_desc_get(core->io, r_io_fd_get_current(core->io));
		if (d) {
			r_bin_reload(core->bin, d->fd, 0);
		}
	}

	r_core_free(core);
	free(buf);
	return 0;
}