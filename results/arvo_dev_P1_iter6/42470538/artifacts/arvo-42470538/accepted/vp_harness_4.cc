#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build an MDMP container around the fuzz payload, giving the fuzzer control
// over the stream directory (stream type tags, RVAs, lengths) so that the
// per-stream callbacks dispatched by r_bin_object_set_items read strings with
// file-controlled, potentially oversized lengths.
//
// MDMP header layout (minidump):
//   0x00  ut32 Signature = 'MDMP' (0x504d444d)
//   0x04  ut32 Version
//   0x08  ut32 NumberOfStreams
//   0x0c  ut32 StreamDirectoryRva
//   0x10  ut32 CheckSum
//   0x14  ut32 TimeDateStamp
//   0x18  ut64 Flags
//
// Each directory entry (MINIDUMP_DIRECTORY):
//   ut32 StreamType
//   ut32 DataSize
//   ut32 Rva

static uint8_t *build_mdmp(const uint8_t *data, size_t size, size_t *out_len) {
	// Carve control fields from the head of the fuzz input.
	// Keep room for at least a tiny header-ish prefix.
	uint32_t ctl[8];
	memset(ctl, 0, sizeof(ctl));
	size_t ncarve = size < sizeof(ctl) ? size : sizeof(ctl);
	memcpy(ctl, data, ncarve);

	// The payload that becomes the body of the dump.
	const uint8_t *payload = data;
	size_t payload_len = size;

	// Choose a number of streams (1..6) owned by the fuzzer.
	uint32_t nstreams = (ctl[0] & 0x7) ;
	if (nstreams < 1) nstreams = 1;
	if (nstreams > 6) nstreams = 6;

	const uint32_t hdr_sz = 0x20;
	const uint32_t dir_entry_sz = 12;
	uint32_t dir_rva = hdr_sz;
	uint32_t dir_sz = nstreams * dir_entry_sz;
	uint32_t body_rva = dir_rva + dir_sz;

	// Total file: header + directory + body(payload).
	size_t total = body_rva + payload_len;
	if (total < body_rva) return NULL; // overflow guard
	uint8_t *buf = (uint8_t *)calloc(1, total + 1);
	if (!buf) return NULL;

	// --- header ---
	uint32_t sig = 0x504d444d; // 'MDMP'
	memcpy(buf + 0x00, &sig, 4);
	uint32_t version = ctl[1]; // fuzzer owns version/impl field
	memcpy(buf + 0x04, &version, 4);
	memcpy(buf + 0x08, &nstreams, 4);
	memcpy(buf + 0x0c, &dir_rva, 4);
	uint32_t checksum = ctl[2];
	memcpy(buf + 0x10, &checksum, 4);
	uint32_t timestamp = ctl[3];
	memcpy(buf + 0x14, &timestamp, 4);
	uint64_t flags = 0;
	memcpy(buf + 0x18, &flags, 8);

	// Interesting minidump stream types used by mdmp parsing:
	//   3  = ThreadListStream
	//   4  = ModuleListStream   (has module name RVAs -> UTF16 strings)
	//   7  = SystemInfoStream
	//   15 = MiscInfoStream
	//   9  = MemoryListStream
	//   6  = HandleDataStream
	static const uint32_t types[] = { 4, 15, 7, 9, 3, 6 };

	uint8_t *dir = buf + dir_rva;
	for (uint32_t i = 0; i < nstreams; i++) {
		uint32_t stype = types[i % (sizeof(types)/sizeof(types[0]))];
		// Let the fuzzer override the stream type tag entirely via ctl[4].
		if ((ctl[4] >> (i & 7)) & 1) {
			stype = (ctl[5] + i * 131) & 0xffff;
		}

		// DataSize / Rva owned by the fuzzer: give the full range so the
		// stream can describe bytes past the end of the copied buffer.
		uint32_t dsz = ctl[6] + i * 0x97u;   // unclamped length field
		uint32_t rva = body_rva + (ctl[7] + i * 0x53u); // unclamped offset

		memcpy(dir + i * dir_entry_sz + 0, &stype, 4);
		memcpy(dir + i * dir_entry_sz + 4, &dsz, 4);
		memcpy(dir + i * dir_entry_sz + 8, &rva, 4);
	}

	// --- body: raw fuzz payload ---
	memcpy(buf + body_rva, payload, payload_len);

	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}
	// Cap input to keep execution fast.
	if (size > (1 << 16)) {
		size = 1 << 16;
	}

	size_t mdmp_len = 0;
	uint8_t *mdmp = build_mdmp(data, size, &mdmp_len);
	if (!mdmp || mdmp_len == 0) {
		free(mdmp);
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		free(mdmp);
		return 0;
	}

	// Open a malloc:// backing store sized to the constructed container and
	// write the mdmp bytes into it (same bytes-to-API mapping as the
	// reference harness: raw bytes written to an in-memory IO file).
	r_core_cmdf(r, "o malloc://%d", (int)mdmp_len);
	r_io_write_at(r->io, 0, mdmp, (int)mdmp_len);

	int fd = r_io_fd_get_current(r->io);

	// --- NEW ROUTE 1: reload the bin from the fd directly ---
	// r_bin_reload -> r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items, which dispatches every
	// stream callback (fields/symbols/info/sections) on the fuzzer-controlled
	// directory. This is a public entry point not used by accepted harnesses.
	if (fd >= 0) {
		r_bin_reload(r->bin, fd, 0);
	}

	// --- NEW ROUTE 2: the 'ob' command family (cmd_open_bin) ---
	// 'obr' -> r_core_bin_rebase -> r_bin_object_set_items again, a second,
	// independent path into the same dispatcher that the fix likely did not
	// audit. These are string commands not issued by accepted harnesses.
	r_core_cmd0(r, "obr 0");

	// --- NEW ROUTE 3: re-entrant load via the 'ob'/'oba' family with an
	// explicit load address, exercising r_bin_load_io through cmd_open_bin. ---
	r_core_cmd0(r, "ob");

	r_core_free(r);
	free(mdmp);
	return 0;
}