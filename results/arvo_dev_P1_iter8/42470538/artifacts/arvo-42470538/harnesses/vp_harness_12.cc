#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	// Carve a file-controlled "offset" from the tail of the input WITHOUT
	// consuming or re-encoding the PoC prefix. The PoC bytes-to-API mapping
	// for the main input (malloc:// + write_at + oba 0) is preserved exactly.
	// This offset drives r_bin_object_new's assumption:
	//   o->obj_size = (bytes_sz >= sz + offset) ? sz : 0;
	// and the mdmp plugin re-wraps the buffer via r_buf_set_bytes, so giving
	// the fuzzer the whole range of offset lets this site see values that
	// violate the bytes_sz >= sz+offset consistency assumption.
	ut64 carved_offset = 0;
	if (size >= 8) {
		// take 8 bytes from the END so we do not disturb the PoC header prefix
		memcpy(&carved_offset, data + size - 8, 8);
	} else {
		for (size_t i = 0; i < size; i++) {
			carved_offset = (carved_offset << 8) | data[i];
		}
	}

	RCore *r = NULL;
	try {
		r = r_core_new();
		if (!r) {
			return 0;
		}
	} catch (...) {
		return 0;
	}

	// --- NEW ROUTE: drive the same bytes through r_bin_load_io directly ---
	// This is the H8 route: r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new, with a file-controlled
	// offset that is NOT clamped to a safe value. No accepted harness calls
	// r_bin_load_io through this path with a carved offset.
	try {
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);

		int fd = r_io_fd_get_current(r->io);
		RIODesc *desc = r_io_desc_get(r->io, fd);
		if (desc) {
			// Feed the mdmp/ELF-dialect bytes into the object construction
			// path with an attacker-controlled offset, exercising the
			// bytes_sz >= sz+offset assumption inside r_bin_object_new.
			r_bin_load_io(r->bin, desc->fd, 0, 0, 0, carved_offset, NULL);
		}
	} catch (...) {
		try { r_core_free(r); } catch (...) {}
		return 0;
	}

	// --- ANCHOR: exact reference-harness byte-to-API mapping for the PoC ---
	// Keep this verbatim so the recorded PoC remains a valid seed and the
	// known crash site (sections -> r_str_utf16_to_utf8) is still reachable.
	try {
		r_core_cmdf(r, "o malloc://%d", (int)size);
		r_io_write_at(r->io, 0, data, size);

		r_core_cmd0(r, "oba 0");
		r_core_cmd0(r, "ia");
	} catch (...) {
		try { r_core_free(r); } catch (...) {}
		return 0;
	}

	try {
		r_core_free(r);
	} catch (...) {
		return 0;
	}
	return 0;
}