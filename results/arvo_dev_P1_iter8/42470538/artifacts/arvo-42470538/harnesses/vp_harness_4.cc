#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// MDMP constants (from minidump format)
#define MDMP_MAGIC 0x504d444dUL /* "MDMP" */
#define MemoryInfoListStream 16
#define Memory64ListStream 9
#define ModuleListStream 4

static void w32(uint8_t *p, uint32_t v) {
	p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
	p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void w64(uint8_t *p, uint64_t v) {
	w32(p, (uint32_t)v); w32(p + 4, (uint32_t)(v >> 32));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	// Carve controlling fields from the fuzz input.
	// The fuzzer owns NumberOfEntries, the RVA, and record SizeOfEntry.
	if (size < 16) {
		return 0;
	}
	uint32_t number_of_entries = (uint32_t)(data[0] | (data[1] << 8) |
		(data[2] << 16) | ((uint32_t)data[3] << 24));
	uint32_t stream_rva = (uint32_t)(data[4] | (data[5] << 8) |
		(data[6] << 16) | ((uint32_t)data[7] << 24));
	uint32_t size_of_entry = (uint32_t)(data[8] | (data[9] << 8));
	uint32_t stream_type_sel = data[10] & 1;

	// Build an MDMP container in-harness so the loader selects the mdmp
	// plugin and walks the MemoryInfoList / Memory64List stream.
	//
	// Layout:
	//   [0x00] MINIDUMP_HEADER (32 bytes)
	//   [0x20] directory: one MINIDUMP_DIRECTORY entry (12 bytes)
	//   [0x2c] the stream body (MemoryInfoList or Memory64List header)
	//   ...    plus the fuzzed payload tail appended for the record array.
	const size_t hdr_sz = 32;
	const size_t dir_sz = 12;
	const size_t minilist_hdr = 16;
	const size_t tail_off = hdr_sz + dir_sz + minilist_hdr;

	// payload tail: the remaining fuzz bytes become record data
	const uint8_t *payload = data + 11;
	size_t payload_sz = size - 11;

	size_t total = tail_off + payload_sz;
	if (total < tail_off + 1) {
		total = tail_off + 1;
	}
	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return 0;
	}

	// --- MINIDUMP_HEADER ---
	w32(buf + 0, MDMP_MAGIC);     // Signature
	w32(buf + 4, 0xa793);         // Version (fuzz-provided-ish, matches PoC bytes)
	w32(buf + 8, 1);              // NumberOfStreams
	w32(buf + 12, (uint32_t)hdr_sz); // StreamDirectoryRva -> 0x20
	w32(buf + 16, 0);             // CheckSum
	w32(buf + 20, 0);             // TimeDateStamp
	w64(buf + 24, 0);             // Flags

	// --- MINIDUMP_DIRECTORY (one entry) ---
	uint32_t stype = stream_type_sel ? Memory64ListStream : MemoryInfoListStream;
	w32(buf + hdr_sz + 0, stype);                    // StreamType
	// DataSize: let it reflect the stream body size (fuzzer gets influence via payload)
	uint32_t data_size = (uint32_t)(minilist_hdr + payload_sz);
	w32(buf + hdr_sz + 4, data_size);                // DataSize
	// Location RVA: point at our stream body by default, but let the fuzzer
	// override it fully so the count/offset can run past end of buffer.
	uint32_t loc_rva = stream_rva ? stream_rva : (uint32_t)(hdr_sz + dir_sz);
	w32(buf + hdr_sz + 8, loc_rva);                  // Rva

	// --- MemoryInfoList / Memory64List header ---
	// For MemoryInfoList:
	//   ULONG SizeOfHeader; ULONG SizeOfEntry; ULONG64 NumberOfEntries;
	// For Memory64List:
	//   ULONG64 NumberOfMemoryRanges; RVA64 BaseRva;
	// We give the fuzzer control over NumberOfEntries and SizeOfEntry so the
	// record walk can index past the r_buf_set_bytes-allocated buffer.
	if (!stream_type_sel) {
		w32(buf + tail_off - minilist_hdr + 0, minilist_hdr); // SizeOfHeader
		w32(buf + tail_off - minilist_hdr + 4, size_of_entry); // SizeOfEntry (fuzzed)
		w64(buf + tail_off - minilist_hdr + 8, number_of_entries); // NumberOfEntries (fuzzed)
	} else {
		w64(buf + tail_off - minilist_hdr + 0, number_of_entries); // NumberOfMemoryRanges
		w64(buf + tail_off - minilist_hdr + 8, stream_rva);        // BaseRva (fuzzed)
	}

	// Splice the remaining fuzz bytes into the record array region.
	if (payload_sz) {
		memcpy(buf + tail_off, payload, payload_sz);
	}

	// --- Drive it through a NEW route: open via malloc://, then load the
	//     bin explicitly via r_bin_load_io path using the 'oba' command and
	//     subsequently exercise the mem/maps and info callbacks that reach
	//     r_bin_mdmp_get_mem_info / r_bin_mdmp_get_srwx. ---
	RCore *core = NULL;
	try {
		core = r_core_new();
		if (!core) {
			free(buf);
			return 0;
		}

		char ocmd[64];
		snprintf(ocmd, sizeof(ocmd), "o malloc://%zu", total);
		r_core_cmd0(core, ocmd);
		r_io_write_at(core->io, 0, buf, total);

		// Load the bin object from the current fd via the bin-load path.
		// This reaches r_bin_load_io -> r_bin_load_io2 ->
		// r_bin_file_new_from_bytes -> r_bin_object_new ->
		// r_bin_object_set_items, which invokes the mdmp plugin's
		// mem/maps callbacks (r_bin_mdmp_get_mem_info / get_srwx).
		r_core_cmd0(core, "oba 0");

		// Now explicitly exercise the parsed mdmp state through commands
		// that walk the memory-info / section tables, driving the sibling
		// accessors rather than only the string-conversion path:
		//   iM  -> memory maps (mem callback)
		//   iS  -> sections (section/srwx walk)
		//   iH  -> headers / fields
		// These are different modes than the reference harness's "ia".
		r_core_cmd0(core, "iM");   // maps / mem -> r_bin_mdmp_get_mem_info
		r_core_cmd0(core, "iS");   // sections -> r_bin_mdmp_get_srwx walk
		r_core_cmd0(core, "iH");   // headers / fields
		r_core_cmd0(core, "i");    // generic info aggregation

		r_core_free(core);
	} catch (...) {
		if (core) {
			try { r_core_free(core); } catch (...) {}
		}
		free(buf);
		return 0;
	}

	free(buf);
	return 0;
}