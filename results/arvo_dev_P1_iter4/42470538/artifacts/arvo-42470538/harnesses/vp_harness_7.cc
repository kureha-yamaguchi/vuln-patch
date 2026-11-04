#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H6: drive MDMP bytes into r_bin_object_new through the alternate public
// entry point r_bin_file_new_from_fd (open an in-memory fd first), rather
// than the reference harness's "oba 0" -> r_bin_load_io path.
//
// Root cause under test: sections() in the minidump plugin derives a
// UTF-16 string pointer + length from unvalidated in-file RVAs/counts and
// hands them to r_str_utf16_to_utf8 without checking the string stays
// inside the mapped buffer. r_bin_object_new re-makes the assumption that
// a successfully-"loaded" object has string RVAs that fit in binfile->buf
// on EVERY entry point, so reaching set_items->sections through
// r_bin_file_new_from_fd exercises the same flaw on a different route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need enough bytes to carry a minidump header + some directory data.
	if (size < 32) {
		return 0;
	}

	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}
	if (!core->bin) {
		return 0;
	}

	// Build an MDMP container in the harness so the minidump plugin claims
	// the bytes, then splice fuzz bytes into the stream-directory region so
	// the fuzzer starts inside the right dialect and controls the RVAs/
	// counts that size the UTF-16 reads in sections().
	//
	// MINIDUMP_HEADER layout (little-endian):
	//   +0  ut32 Signature   = 'MDMP' (0x504d444d)
	//   +4  ut32 Version     = 0xa793 (recorded PoC uses 93 a7)
	//   +8  ut32 NumberOfStreams
	//   +12 ut32 StreamDirectoryRva
	//   +16 ut32 CheckSum
	//   +20 ut32 TimeDateStamp
	//   +24 ut64 Flags
	const size_t hdrlen = 32;
	size_t total = size + hdrlen;
	uint8_t *buf = (uint8_t *) malloc (total);
	if (!buf) {
		return 0;
	}

	// Fixed magic + version so the mdmp plugin's check_bytes accepts it.
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
	buf[4] = 0x93; buf[5] = 0xa7; buf[6] = 0x00; buf[7] = 0x00;

	// Carve the controlling fields from the fuzz input explicitly and give
	// libFuzzer the whole range (do not clamp to "safe" values): these are
	// exactly the stream count / directory RVA that decide where sections()
	// reads its UTF-16 strings from.
	uint32_t num_streams = (uint32_t) data[0]
		| ((uint32_t) data[1] << 8)
		| ((uint32_t) data[2] << 16)
		| ((uint32_t) data[3] << 24);
	uint32_t dir_rva = (uint32_t) data[4]
		| ((uint32_t) data[5] << 8)
		| ((uint32_t) data[6] << 16)
		| ((uint32_t) data[7] << 24);

	// NumberOfStreams
	buf[8]  = (uint8_t) (num_streams & 0xff);
	buf[9]  = (uint8_t) ((num_streams >> 8) & 0xff);
	buf[10] = (uint8_t) ((num_streams >> 16) & 0xff);
	buf[11] = (uint8_t) ((num_streams >> 24) & 0xff);
	// StreamDirectoryRva
	buf[12] = (uint8_t) (dir_rva & 0xff);
	buf[13] = (uint8_t) ((dir_rva >> 8) & 0xff);
	buf[14] = (uint8_t) ((dir_rva >> 16) & 0xff);
	buf[15] = (uint8_t) ((dir_rva >> 24) & 0xff);
	// CheckSum / TimeDateStamp / Flags: let the fuzz bytes bleed in.
	memcpy (buf + 16, data + 8, 16 <= size - 8 ? 16 : size - 8);

	// The remaining fuzz bytes become the file body: stream directory
	// entries, MemoryInfo/Module records and the UTF-16 string blobs whose
	// RVAs are unvalidated against the (short) buffer.
	memcpy (buf + hdrlen, data, size);

	// Open an in-memory fd and write the crafted container into it. This is
	// the same bytes-to-IO mapping the reference harness uses, but we drive
	// the object construction through a different public API below.
	r_core_cmdf (core, "o malloc://%u", (unsigned) total);
	int fd = r_io_fd_get_current (core->io);
	if (fd < 0) {
		free (buf);
		return 0;
	}
	r_io_write_at (core->io, 0, buf, total);

	// NEW ROUTE: construct the binfile/object via r_bin_file_new_from_fd,
	// an uncovered public entry point into r_bin_object_new ->
	// r_bin_object_set_items -> sections. Zero the options struct and set
	// only the fd/rawstr so the defaults pick the minidump plugin by bytes.
	RBinFileOptions opt;
	memset (&opt, 0, sizeof (opt));
	opt.rawstr = 0;
	opt.fd = fd;
	opt.baseaddr = 0;
	opt.loadaddr = 0;
	opt.sz = total;
	opt.xtr_name = NULL;
	opt.name = NULL;

	// This drives the full set_items() callback chain (including
	// sections()) on a freshly parsed, unvalidated object -- the exact
	// assumption H6 says r_bin_object_new re-makes on every entry point.
	RBinFile *bf = r_bin_file_new_from_fd (core->bin, fd, &opt);

	// If we got an object, poke it through a second region path the
	// reference harness never takes: r_bin_file_object_add already ran
	// inside r_bin_object_new; now rebase, which re-enters
	// r_bin_object_set_items -> sections with attacker RVAs again.
	if (bf) {
		r_bin_file_set_cur_binfile (core->bin, bf);
		// Re-run set_items via a rebase on a controlled base address.
		r_core_bin_rebase (core, (ut64) dir_rva);
	}

	free (buf);
	return 0;
}