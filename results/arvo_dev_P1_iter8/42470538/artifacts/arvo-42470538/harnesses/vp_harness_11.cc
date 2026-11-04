#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H8: r_bin_object_new — the obj_size/bsz consistency assumption
// Route: r_core_file_open (new public entry) + r_bin_load_as with a
// file-controlled offset, so r_bin_object_new is entered with a non-zero
// offset vs the actual buffer size, exercising the decoupled-size path
// for an MDMP container. The embedded MDMP stream offset/length fields are
// carved from the fuzz bytes and left unclamped.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static int inited = 0;
	if (!inited) {
		inited = 1;
	}

	if (size < 8) {
		return 0;
	}

	// Carve a file-controlled "offset" for r_bin_load_as from the first bytes.
	// Give libFuzzer the full low range; do not clamp to a safe value.
	ut64 fileoffset = (ut64)data[0] | ((ut64)data[1] << 8);

	// Build an MDMP container in-harness so the fuzzer starts inside the
	// right dialect. MDMP signature "MDMP", version word, then a stream
	// directory count/rva taken from the fuzz input, then the payload.
	//
	// Minidump header layout (little-endian):
	//   ut32 Signature = 'PMDM' (bytes "MDMP")
	//   ut32 Version
	//   ut32 NumberOfStreams
	//   ut32 StreamDirectoryRva
	//   ut32 CheckSum
	//   ut32 TimeDateStamp
	//   ut64 Flags
	//
	// We splice fuzzer-owned bytes into NumberOfStreams and
	// StreamDirectoryRva so the mdmp parser walks file-controlled
	// stream descriptors that may point past the real buffer.
	size_t payload_off = 2;
	size_t payload_len = size - payload_off;

	size_t hdr = 32;
	size_t total = hdr + payload_len;
	if (total < hdr) {
		return 0;
	}

	ut8 *buf = (ut8 *)malloc(total);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, hdr);

	// Signature "MDMP"
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
	// Version: use a couple of fuzz bytes if present, else a plausible value
	ut32 version = 0x0000A793;
	if (payload_len >= 2) {
		version = (ut32)data[payload_off] | ((ut32)data[payload_off + 1] << 8);
	}
	memcpy(buf + 4, &version, 4);

	// NumberOfStreams and StreamDirectoryRva from fuzz bytes (unclamped)
	ut32 num_streams = 0;
	ut32 dir_rva = 0;
	if (payload_len >= 4) {
		num_streams = (ut32)data[payload_off + 2] | ((ut32)data[payload_off + 3] << 8);
	}
	if (payload_len >= 8) {
		dir_rva = (ut32)data[payload_off + 4]
			| ((ut32)data[payload_off + 5] << 8)
			| ((ut32)data[payload_off + 6] << 16)
			| ((ut32)data[payload_off + 7] << 24);
	}
	memcpy(buf + 8, &num_streams, 4);
	memcpy(buf + 12, &dir_rva, 4);

	// Copy the rest of the fuzz payload after the header. This includes the
	// stream directory and record bytes the parser walks (module names,
	// UTF-16 string offset/length fields), which drive sections() and the
	// decoupled-size path in r_bin_object_new.
	if (payload_len) {
		memcpy(buf + hdr, data + payload_off, payload_len);
	}

	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	// NEW ROUTE: open an in-memory file via the public file-open entry point
	// (r_core_file_open is not in the already-covered set), then write our
	// MDMP container into it and drive r_bin_load_as with a file-controlled
	// offset so r_bin_object_new sees a non-zero offset vs buffer size.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);

	try {
		RCoreFile *cf = r_core_file_open(core, uri, R_IO_READ | R_IO_WRITE, 0);
		if (cf) {
			int fd = cf->fd;
			r_io_write_at(core->io, 0, buf, total);

			// Drive the bin load with a fuzzer-controlled fileoffset.
			// This reaches r_bin_load_io -> r_bin_file_new_from_bytes
			// -> r_bin_object_new with offset != 0, exercising the
			// bytes_sz >= sz + offset consistency assumption for MDMP.
			r_bin_load_as(core->bin, uri, 0, 0, 0, fd, core->bin->rawstr,
				0, NULL);

			// Second load with an explicit file offset carved from input,
			// so the mdmp plugin re-wraps the buffer and later-parsed
			// offsets are decoupled from the obj_size check.
			r_bin_load_as(core->bin, uri, 0, 0, 0, fd, core->bin->rawstr,
				(int)fileoffset, NULL);

			// Also reload, driving r_bin_reload -> r_bin_load_io again.
			r_bin_reload(core->bin, fd, 0);
		}
	} catch (...) {
		r_core_free(core);
		free(buf);
		return 0;
	}

	r_core_free(core);
	free(buf);
	return 0;
}