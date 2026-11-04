#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Carve a fuzzer-controlled offset from the leading bytes, but keep the
	// remainder as the real PoC payload fed to the API exactly like the
	// reference harness (malloc:// + write + oba). We do NOT consume a prefix
	// from the payload: the whole (data,size) is written to the buffer so the
	// recorded PoC bytes still land unchanged at offset 0.

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Create an in-memory file of exactly `size` bytes and fill it with the
	// fuzz input, identical to the reference harness's mapping.
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	// Anchor: the reference harness does `oba 0`. We keep that exact call so
	// the recorded PoC still reaches bin_pe_get_certificate -> r_buf_read.
	// But FIRST we open a NEW route into r_bin_object_new via the "oba <addr>"
	// path with a nonzero, fuzzer-controlled offset. cmd_open_bin's 'a' branch
	// sets opt.offset = addr and opt.loadaddr = addr, driving
	// r_bin_object_new(..., offset=addr, sz=1024*1024) where the
	// (bytes_sz >= sz + offset) arithmetic and `bytes_sz - offset` underflow
	// assumption lives (H8). The fuzzer owns `addr`, so it can push offset
	// past the buffer size and exercise the size-arithmetic sibling.
	ut64 addr = 0;
	if (size >= 8) {
		memcpy(&addr, data, 8);
	} else if (size > 0) {
		memcpy(&addr, data, size);
	}

	// Drive the new route with the fuzzer-controlled offset BEFORE the
	// anchored crash so that on a fixed build the whole harness runs and the
	// fuzzer explores the offset/size arithmetic in r_bin_object_new.
	char cmd[64];
	snprintf(cmd, sizeof(cmd), "oba 0x%" PFMT64x, addr);
	r_core_cmd0(r, cmd);

	// Also exercise a couple of smaller / boundary offsets derived from the
	// input so the fuzzer can hit the exact (offset == bytes_sz),
	// (offset == bytes_sz + 1) and small-nonzero cases that make
	// `bytes_sz - offset` underflow or make the load_bytes branch selected.
	if (size > 0) {
		ut64 near = (ut64)size - (addr % (size + 1));
		snprintf(cmd, sizeof(cmd), "oba 0x%" PFMT64x, near);
		r_core_cmd0(r, cmd);
	}

	// Anchor exactly as the reference harness: this reproduces the recorded
	// PoC's path into bin_pe_get_certificate / r_buf_read at offset 0.
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
	return 0;
}