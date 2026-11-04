#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: drive r_bin_object_set_items -> cp->strings via a NEW route.
// New project functions used (not in the accepted set):
//   r_core_file_open (route-in), r_config_set_i / r_config_set (strings filter),
//   plus izz/iz commands that explicitly invoke cp->strings.
// We build an MDMP container header in-harness and splice the fuzz bytes into
// the stream-directory / string-length controlling region so the fuzzer owns
// the offset/length fields that drive r_str_utf16_to_utf8's len_src.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few bytes to carve the controlling fields.
	if (size < 16) {
		return 0;
	}

	// Build an MDMP-magic container. The minidump plugin keys on "MDMP" (or
	// "PMDM"/signature) at offset 0. We emit the fixed magic/version, then
	// splice fuzz-controlled bytes into the stream directory region where
	// the RVA/size fields live. We do NOT clamp these: the fuzzer owns the
	// out-of-range offset/length that drives the unchecked UTF-16 read.
	//
	// Minidump header layout (MINIDUMP_HEADER, 32 bytes):
	//   ut32 Signature        ("MDMP" == 0x504d444d little-endian)
	//   ut32 Version
	//   ut32 NumberOfStreams
	//   ut32 StreamDirectoryRva
	//   ut32 CheckSum
	//   ut32 TimeDateStamp
	//   ut64 Flags
	//
	// We carve NumberOfStreams / StreamDirectoryRva from the fuzz bytes so
	// the fuzzer can point the directory anywhere, and we append the raw
	// fuzz payload as the stream/directory/string backing bytes.

	size_t total = 32 + size;
	uint8_t *buf = (uint8_t *) malloc (total);
	if (!buf) {
		return 0;
	}
	memset (buf, 0, total);

	// Signature "MDMP"
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';

	// Version (fuzz-controlled low bytes)
	buf[4] = data[0];
	buf[5] = data[1];
	buf[6] = 0xa7;
	buf[7] = 0x08;

	// NumberOfStreams (fuzz-controlled, unclamped)
	buf[8]  = data[2];
	buf[9]  = data[3];
	buf[10] = data[4];
	buf[11] = data[5];

	// StreamDirectoryRva (fuzz-controlled, unclamped - this points the
	// directory walk at an arbitrary offset, driving the RVA/size fields
	// that end up as src/len_src into r_str_utf16_to_utf8)
	buf[12] = data[6];
	buf[13] = data[7];
	buf[14] = data[8];
	buf[15] = data[9];

	// CheckSum / TimeDateStamp left as carved-ish
	buf[16] = data[10];
	buf[17] = data[11];
	buf[18] = data[12];
	buf[19] = data[13];

	// Rest of header stays zeroed, then append the full fuzz payload so the
	// directory/string tables the plugin reads are fuzzer-controlled.
	memcpy (buf + 32, data, size);

	// One-time library init pattern mirrors the reference harness.
	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	// Keep things quiet/fast and bounded.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "scr.color", 0);
	r_config_set_i (core->config, "bin.strings", 1);
	// Ensure strings filter rule is active so cp->strings is invoked during
	// r_bin_object_set_items (R_BIN_REQ_STRINGS path).
	r_config_set_i (core->config, "bin.rawstr", 0);

	// NEW ROUTE: load via an in-memory malloc:// URI and write our crafted
	// MDMP bytes, then open the bin through a different command surface than
	// the reference harness (which used "oba 0" + "ia"). We drive the
	// strings callback explicitly.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) total);

	// r_core_file_open is a not-yet-exercised region entry point; use it to
	// open the IO descriptor, then write our bytes and trigger bin loading.
	RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (cf) {
		r_io_write_at (core->io, 0, buf, total);

		// Force the bin subsystem to (re)parse from the current fd. This
		// routes through r_bin_load_io -> r_bin_load_io2 ->
		// r_bin_file_new_from_bytes -> r_bin_object_new ->
		// r_bin_object_set_items, which invokes cp->strings for mdmp.
		int fd = r_io_fd_get_current (core->io);
		if (fd >= 0) {
			r_bin_reload (core->bin, fd, 0);
		}

		// Explicitly drive the strings callback path again via commands
		// that list bin strings (cp->strings output). These are distinct
		// from the reference harness's "ia". "izz" lists raw/whole-binary
		// strings, "iz" lists data-section strings - both go through the
		// strings machinery of the loaded object.
		r_core_cmd0 (core, "iz");
		r_core_cmd0 (core, "izz");
		// Also exercise the info + sections dispatch for breadth.
		r_core_cmd0 (core, "iS");
	}

	r_core_free (core);
	free (buf);
	return 0;
}