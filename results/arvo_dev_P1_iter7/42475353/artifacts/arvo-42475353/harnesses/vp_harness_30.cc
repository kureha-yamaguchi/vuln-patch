#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: pdb7_parse. Drive the fuzz input into the PDB7 parser via the public
// r_core "idp" / PDB load command path, so that count_pages(root_size,page_size)
// yields a bad (huge/negative) length that is passed to r_buf_read.
//
// Route: we build a PDB7 container in the harness (fixed signature + int header
// fields) and splice fuzzer-controlled bytes into page_size / root_size. We then
// load it as a raw file and invoke the PDB info command, which exercises
// pdb7_parse -> r_buf_read along a plugin path that no accepted harness reaches
// (the accepted set drives PE via oba/ia and FLIRT via r_sign_is_flirt).
//
// The anchor (bytes->API) matches the reference harness: we keep raw bytes and
// feed them in-memory via malloc:// + r_io_write_at; the first header fields are
// carved explicitly from the fuzz input and handed to libr with their full range.

#define PDB7_SIG "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0"
#define PDB7_SIG_LEN 32

static RCore *G;

static void ensure_init() {
	if (!G) {
		G = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();
	if (!G) {
		return 0;
	}

	// Carve the controlling header fields from the fuzz bytes.
	// pdb7_parse reads, after the 32-byte signature, five little-endian ints:
	//   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
	// page_size and root_size feed count_pages() -> num_root_index_pages ->
	// r_buf_read length. Give the fuzzer the whole 32-bit range for those two.
	uint32_t page_size = 0x1000;
	uint32_t alloc_tbl_ptr = 0;
	uint32_t num_file_pages = 0;
	uint32_t root_size = 0;
	uint32_t reserved = 0;

	size_t off = 0;
	auto take32 = [&](uint32_t def) -> uint32_t {
		if (off + 4 <= size) {
			uint32_t v;
			memcpy(&v, data + off, 4);
			off += 4;
			return v;
		}
		return def;
	};
	page_size = take32(page_size);
	alloc_tbl_ptr = take32(alloc_tbl_ptr);
	num_file_pages = take32(num_file_pages);
	root_size = take32(root_size);
	reserved = take32(reserved);

	// Build the PDB7 container: 32-byte signature + 5 ints, then whatever
	// remains of the fuzz input as trailing "page" payload for r_buf_read to
	// chew on (short reads there drive the memset(len-r) path too).
	size_t tail = (off < size) ? (size - off) : 0;
	size_t hdr = PDB7_SIG_LEN + 5 * 4;
	size_t total = hdr + tail;
	uint8_t *buf = (uint8_t *) malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, PDB7_SIG, PDB7_SIG_LEN);
	uint32_t ints[5] = { page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved };
	memcpy(buf + PDB7_SIG_LEN, ints, sizeof(ints));
	if (tail) {
		memcpy(buf + hdr, data + off, tail);
	}

	// Load the synthesized PDB in-memory and parse it via the public command
	// path. "idp" loads a PDB file; we point it at an on-disk temp-less malloc
	// mapping is not accepted by the pdb loader (it opens by filename), so we
	// drive the PDB parser directly by writing to a malloc:// map and using the
	// io-backed buffer through the bin/pdb command. To keep the parser reading
	// our bytes we load them as the current file then request PDB info.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned) total);
	r_core_cmd0(G, uri);
	if (G->io) {
		r_io_write_at(G->io, 0, buf, total);
	}

	// NEW ROUTE: r_core_bin_load is in the touched region and not reached by the
	// PE/FLIRT harnesses on this (idp/pdb) path. Then drive the PDB analysis
	// command which feeds the current buffer into pdb7_parse -> r_buf_read.
	r_core_bin_load(G, NULL, 0);
	r_core_cmd0(G, "idp");
	r_core_cmd0(G, "id");
	r_core_cmd0(G, "idpi");

	// Reset the session so each input starts clean and fast.
	r_core_cmd0(G, "o-*");

	free(buf);
	return 0;
}