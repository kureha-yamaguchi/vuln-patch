#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H5: r_bin_mdmp_get_srwx / mdmp memory-descriptor walking, reached via
// cp->sections / cp->mem under r_bin_object_set_items when an MDMP buffer is
// loaded through the bin loader public API.
//
// New route: this harness drives the input through r_bin_load / r_bin_reload
// (public bin entry points not used by the accepted harnesses) instead of the
// "oba 0" command path, and constructs the MDMP container header in-harness so
// the fuzzer starts inside the minidump dialect. The fuzz bytes own the stream
// directory count / RVA and the memory descriptor RVA/count fields, which are
// the file-controlled offsets that the srwx/mem walkers trust to lie inside the
// r_buf_set_bytes-allocated buffer.

static RCore *g_core = NULL;

static inline void put_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// MDMP header is 32 bytes; need a little fuzz payload to control fields.
	if (size < 16) {
		return 0;
	}

	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
		// Keep things quiet / fast.
		r_config_set_i (g_core->config, "scr.interactive", 0);
		r_config_set_i (g_core->config, "cfg.debug", 0);
	}
	RCore *core = g_core;

	// Build an MDMP container. The minidump header layout:
	//   0x00 Signature "MDMP"  (0x504d444d LE)
	//   0x04 Version
	//   0x08 NumberOfStreams
	//   0x0C StreamDirectoryRva
	//   0x10 CheckSum
	//   0x14 TimeDateStamp
	//   0x18 Flags (8 bytes)
	// We splice fuzz-controlled bytes into NumberOfStreams and
	// StreamDirectoryRva so the stream-directory / memory-descriptor walkers
	// see counts/offsets the fuzzer owns (not clamped to safe values).

	// Total buffer: fixed 32-byte header + remaining fuzz bytes as stream data.
	size_t body = size; // whole input also used as mutable payload region
	size_t total = 32 + body;
	uint8_t *buf = (uint8_t *) malloc (total);
	if (!buf) {
		return 0;
	}

	// Fixed magic + version to enter the mdmp branch.
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
	put_le32 (buf + 4, 0x0000a793); // version (matches recorded PoC bytes)

	// Fuzzer owns NumberOfStreams and StreamDirectoryRva: carve from input.
	uint32_t num_streams = (uint32_t) (data[0] | (data[1] << 8));
	uint32_t dir_rva = (uint32_t) (data[2] | (data[3] << 8) |
	                               (data[4] << 16) | (data[5] << 24));
	put_le32 (buf + 8, num_streams);
	put_le32 (buf + 12, dir_rva);

	// CheckSum / TimeDateStamp from fuzz bytes too.
	put_le32 (buf + 16, (uint32_t) (data[6] | (data[7] << 8)));
	put_le32 (buf + 20, (uint32_t) (data[8] | (data[9] << 8)));

	// Flags (8 bytes) from fuzz bytes.
	for (int i = 0; i < 8; i++) {
		buf[24 + i] = data[(10 + i) % size];
	}

	// Append the raw fuzz bytes as the stream-directory / descriptor region.
	// This is where the file-controlled RVAs point; mutations here drive the
	// memory descriptor RVA/count fields read by the mdmp srwx/mem walkers.
	memcpy (buf + 32, data, body);

	// Create an in-memory file sized to our container, then write the bytes.
	RIODesc *desc = r_io_open_nomap (core->io, "malloc://1", R_IO_RW, 0644);
	if (!desc) {
		free (buf);
		return 0;
	}
	r_io_use_fd (core->io, desc->fd);

	// Resize-by-reopen trick: write at offset 0 after mapping a sized buffer.
	// Use a sized malloc:// so the buffer matches total length.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *sdesc = r_io_open_nomap (core->io, uri, R_IO_RW, 0644);
	if (!sdesc) {
		// fall back to the first desc
		r_io_desc_write (desc, buf, (int) total);
		sdesc = desc;
	} else {
		r_io_use_fd (core->io, sdesc->fd);
		r_io_desc_write (sdesc, buf, (int) total);
	}
	free (buf);

	int fd = sdesc->fd;

	// NEW ROUTE: load the bin from this fd via the public bin loader entry
	// point r_bin_load (not used by accepted harnesses). This drives the
	// same bytes into r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items,
	// which invokes the mdmp plugin's cp->sections / cp->mem that call into
	// r_bin_mdmp_get_srwx / mem-info walkers (H5).
	try {
		(void) r_bin_load (core->bin, core->bin->file, 0, 0, 0, fd, core->bin->rawstr);
	} catch (...) {
		return 0;
	}

	// SECOND ROUTE / re-entrant use: reload the same fd. r_bin_reload is
	// another public entry into r_bin_load_io not used by accepted harnesses;
	// it re-walks the (attacker-controlled) stream directory and descriptor
	// records, exercising the same srwx/mem assumption a second time.
	try {
		(void) r_bin_reload (core->bin, fd, 0);
	} catch (...) {
		return 0;
	}

	// Drive the parsed bin state through section / info reporting commands so
	// that any lazily-built section/memory lists get populated and iterated.
	try {
		r_core_cmd0 (core, "iS");
		r_core_cmd0 (core, "iSS");
	} catch (...) {
		return 0;
	}

	// Clean up bin files we created so repeated inputs stay cheap; the io
	// descriptors are owned by core->io and freed with the core.
	try {
		r_bin_file_delete_all (core->bin);
	} catch (...) {
		return 0;
	}

	return 0;
}