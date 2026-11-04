#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: pdb7_parse sibling of the PE certificate negative-size-param.
//
// pdb7_parse reads page_size/root_size from the file header, computes
//   num_root_pages      = count_pages(root_size, page_size)
//   num_root_index_pages= count_pages(num_root_pages*4, page_size)
// and then performs
//   r_buf_read(pdb->buf, root_index_pages, 4 * num_root_index_pages);
// with num_root_index_pages derived from file-controlled fields and no lower
// bound check before the read.  A huge root_size / tiny page_size produces an
// enormous (or wrapped-negative) 4*num_root_index_pages length into r_buf_read,
// the same negative-size-param class as the PE certificate `size - 8`.
//
// Route: we reach the PDB code path through the public radare2 command API by
// loading an in-memory buffer whose detection magic is a PDB7 header, then
// driving the pdb parser via the "i*"/pdb analysis commands.  This is a route
// into the r_buf_read region that no accepted harness takes (none touch the
// PDB container).  We build the PDB7 container in the harness and splice the
// fuzzer's bytes into page_size/root_size so libFuzzer owns the full range.
//
// We also anchor on the PoC's bytes-to-API mapping: raw (data,size) is written
// into a malloc:// buffer and parsed via the same o/oba/i commands the
// reference harness uses, so the recorded PE PoC still reaches the PE path.

static const char PDB7_SIG[] = "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0";
// The canonical PDB7 signature is "Microsoft C/C++ MSF 7.00\r\n\x1aDS" + 3 NUL,
// 32 bytes total (PDB7_SIGNATURE_LEN).

static RCore *get_core(void) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
	}
	return core;
}

static void run_pdb_variant(RCore *core, const uint8_t *data, size_t size) {
	// Build a PDB7 container:
	//   [0..31]  signature (32 bytes)
	//   [32..35] page_size   (int, LE)     <- fuzzer controlled
	//   [36..39] alloc_tbl_ptr
	//   [40..43] num_file_pages
	//   [44..47] root_size   (int, LE)     <- fuzzer controlled
	//   [48..51] reserved
	//   [52..]   payload (root_index_pages data etc.)
	const size_t SIG_LEN = 32;
	const size_t HDR_LEN = SIG_LEN + 5 * 4; // 52

	// carve controlling fields from fuzz bytes
	uint32_t page_size = 0x1000;
	uint32_t root_size = 0x7fffffff;
	if (size >= 8) {
		memcpy(&page_size, data, 4);
		memcpy(&root_size, data + 4, 4);
	}

	const uint8_t *payload = (size > 8) ? data + 8 : NULL;
	size_t payload_len = (size > 8) ? size - 8 : 0;

	size_t total = HDR_LEN + payload_len;
	uint8_t *buf = (uint8_t *) malloc(total);
	if (!buf) {
		return;
	}
	memset(buf, 0, HDR_LEN);
	memcpy(buf, PDB7_SIG, SIG_LEN); // includes trailing NULs we set

	uint32_t alloc_tbl_ptr = 0;
	uint32_t num_file_pages = 0;
	uint32_t reserved = 0;
	memcpy(buf + SIG_LEN + 0,  &page_size,     4);
	memcpy(buf + SIG_LEN + 4,  &alloc_tbl_ptr, 4);
	memcpy(buf + SIG_LEN + 8,  &num_file_pages,4);
	memcpy(buf + SIG_LEN + 12, &root_size,     4);
	memcpy(buf + SIG_LEN + 16, &reserved,      4);
	if (payload_len) {
		memcpy(buf + HDR_LEN, payload, payload_len);
	}

	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_write_at(core->io, 0, buf, total);
		// Drive the bin loader (reaches r_bin_open_io -> load path) and
		// the pdb-aware info/analysis commands that exercise pdb7_parse.
		r_core_cmd0(core, "oba 0");
		r_core_cmd0(core, "i");
		r_core_cmd0(core, "id");
		r_core_cmd0(core, "idp");
		r_io_desc_close(desc);
	}
	free(buf);
}

static void run_anchor_pe(RCore *core, const uint8_t *data, size_t size) {
	// Preserve the reference harness bytes-to-API mapping so the recorded PE
	// PoC remains a valid seed: raw bytes into a malloc:// buffer, parsed via
	// the same o/oba/i commands.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", size ? size : (size_t)1);
	RIODesc *desc = r_io_open(core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		if (size) {
			r_io_write_at(core->io, 0, data, size);
		}
		r_core_cmd0(core, "oba 0");
		r_core_cmd0(core, "ia");
		r_io_desc_close(desc);
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	RCore *core = get_core();
	if (!core) {
		return 0;
	}

	// New route first: PDB7 container built in-harness, fuzzer owns
	// page_size/root_size that feed pdb7_parse's unchecked read length.
	run_pdb_variant(core, data, size);

	// Anchor: keep the PoC's own PE path reachable with the reference mapping.
	run_anchor_pe(core, data, size);

	return 0;
}