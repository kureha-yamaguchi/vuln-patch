#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: open a NEW route into r_bin_object_new via r_bin_use_arch and
// r_core_file_open (public entries not exercised by accepted harnesses),
// then drive the mdmp parser so sections()->r_str_utf16_to_utf8 walks a
// file-controlled, un-bounds-checked string pointer.

static RCore *g_core = NULL;

// Build a minimal MDMP container, splicing fuzzer-controlled stream
// directory RVA/count/offset fields into the header so the fuzzer owns the
// values that violate the "string lies inside the buffer" assumption.
static uint8_t *build_mdmp(const uint8_t *data, size_t size, size_t *out_len) {
	// MDMP header is 32 bytes:
	//  0: signature "MDMP"
	//  4: version (u16) + implementation (u16)
	//  8: NumberOfStreams (u32)
	// 12: StreamDirectoryRVA (u32)
	// 16: CheckSum (u32)
	// 20: Reserved/TimeDateStamp (u32)
	// 24: Flags (u64)
	// We leave the remainder as fuzzer payload so stream entries and the
	// string RVAs they reference are mutated freely.
	size_t total = 32 + size;
	uint8_t *buf = (uint8_t *)malloc(total);
	if (!buf) {
		return NULL;
	}
	memset(buf, 0, 32);
	memcpy(buf, "MDMP", 4);

	// version/impl, number of streams, dir RVA, flags: carved from fuzz bytes
	// so the fuzzer controls stream count and directory offset.
	uint32_t ver  = 0x0000A793; // plausible minidump version word
	uint32_t nstr = 1;
	uint32_t rva  = 32;         // directory right after header by default

	if (size >= 4)  { ver  = (uint32_t)(data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)); }
	if (size >= 8)  { nstr = (uint32_t)(data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24)); }
	if (size >= 12) { rva  = (uint32_t)(data[8] | (data[9] << 8) | (data[10] << 16) | (data[11] << 24)); }

	// keep version/impl word
	buf[4] = (uint8_t)(ver & 0xff);
	buf[5] = (uint8_t)((ver >> 8) & 0xff);
	buf[6] = (uint8_t)((ver >> 16) & 0xff);
	buf[7] = (uint8_t)((ver >> 24) & 0xff);
	// NumberOfStreams
	buf[8]  = (uint8_t)(nstr & 0xff);
	buf[9]  = (uint8_t)((nstr >> 8) & 0xff);
	buf[10] = (uint8_t)((nstr >> 16) & 0xff);
	buf[11] = (uint8_t)((nstr >> 24) & 0xff);
	// StreamDirectoryRVA (fuzzer controlled, intentionally unclamped)
	buf[12] = (uint8_t)(rva & 0xff);
	buf[13] = (uint8_t)((rva >> 8) & 0xff);
	buf[14] = (uint8_t)((rva >> 16) & 0xff);
	buf[15] = (uint8_t)((rva >> 24) & 0xff);

	// Append the fuzzer payload (stream directory entries, module lists,
	// misc info, and the UTF-16 string RVAs/lengths all come from here).
	if (size) {
		memcpy(buf + 32, data, size);
	}
	*out_len = total;
	return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Initialise the library once; keep a persistent core for speed.
	if (!g_core) {
		g_core = r_core_new();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// ANCHOR: pass the fuzz bytes through unchanged as the file payload,
	// wrapped in a fixed MDMP header so we start inside the right dialect.
	// The reference harness writes (data,size) into a malloc:// fd; we do
	// the same, but with the magic prepended so the mdmp plugin is chosen.
	size_t clen = 0;
	uint8_t *container = build_mdmp(data, size, &clen);
	if (!container || clen == 0) {
		free(container);
		return 0;
	}

	// Create an in-memory file sized to the container and fill it.
	r_core_cmdf(core, "o malloc://%u", (unsigned)clen);
	r_io_write_at(core->io, 0, container, (int)clen);

	int fd = r_io_fd_get_current(core->io);

	// NEW ROUTE 1: r_bin_load_io directly on the open fd (reaches
	// r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> sections). Offset carved from fuzz bytes so
	// r_bin_object_new's bytes_sz >= sz+offset branch is exercised with a
	// fuzzer-chosen (possibly out-of-range) offset.
	ut64 off = 0;
	if (size >= 16) {
		off = (ut64)(data[12] | (data[13] << 8) | (data[14] << 16) | (data[15] << 24));
	}
	r_bin_load_io(core->bin, fd, 0, 0, 0, off, NULL);

	// NEW ROUTE 2: r_bin_use_arch — a public entry NOT exercised by any
	// accepted harness. It internally rebuilds a bin object via
	// r_bin_object_new on the same buffer, re-driving the mdmp parser
	// through a distinct call path the fix likely never audited.
	r_bin_use_arch(core->bin, "x86", 64, NULL);
	r_bin_use_arch(core->bin, "arm", 32, NULL);

	// NEW ROUTE 3: r_core_bin_load — the high-level loader (calls down to
	// r_bin_load_io variants) on the already-open uri, another entry that
	// reaches r_bin_object_set_items -> sections independently.
	r_core_bin_load(core, NULL, UT64_MAX);

	// Oracle: after a successful load, every section a plugin reports must
	// have a paddr that stays within the buffer the object was built from.
	// A paddr beyond the buffer size is a symptom of exactly the trusted-
	// file-offset assumption behind this bug, and no sanitizer checks it
	// unless the out-of-range read actually faults.
	RBinFile *bf = r_bin_cur(core->bin);
	if (bf && bf->o && bf->buf) {
		ut64 bufsz = r_buf_size(bf->buf);
		RList *secs = bf->o->sections;
		if (secs) {
			RListIter *iter;
			RBinSection *s;
			r_list_foreach (secs, iter, s) {
				if (!s) {
					continue;
				}
				// A section claiming physical bytes entirely past the
				// end of the backing buffer means the plugin trusted a
				// file-controlled offset without bounding it.
				if (s->size > 0 && s->paddr != UT64_MAX &&
				    s->paddr >= bufsz &&
				    s->paddr < 0xffffffff00000000ULL) {
					fprintf(stderr,
						"[oracle:mdmp-section-oob] paddr=0x%llx size=0x%llx bufsz=0x%llx\n",
						(unsigned long long)s->paddr,
						(unsigned long long)s->size,
						(unsigned long long)bufsz);
					std::abort();
				}
			}
		}
	}

	free(container);

	// Reset bin state so the next input starts clean without tearing down
	// the whole core (keep per-input work small).
	r_bin_file_delete_all(core->bin);
	r_core_cmd0(core, "o--");

	return 0;
}