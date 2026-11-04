#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H1: reach sections() in the mdmp plugin via a DIFFERENT route than the
// reference harness. The reference uses `oba 0`; here we drive the same bytes
// through r_core_bin_rebase (the `obr` command), which is the *other* caller of
// r_bin_object_set_items in the static call graph, so cp->sections() is invoked
// along a path the accepted harnesses never take.
//
// We build an MDMP container in the harness so the mdmp plugin is selected,
// splice the fuzzed bytes into the body (stream directory offsets/counts and
// MemoryInfo/Module string RVAs the root cause says are attacker-controlled),
// and leave those fields unclamped for the fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Build an MDMP blob: fixed 'MDMP' magic so the mdmp plugin check_bytes
	// passes, then let the fuzzed bytes populate the minidump header
	// (version / stream count / stream directory RVA) and the stream bodies.
	// We prepend exactly the 4 magic bytes and append the fuzzed payload
	// verbatim (no re-encoding), so the recorded PoC (which already starts
	// with 'MDMP') stays a valid seed after mutation.
	size_t blob_sz;
	uint8_t *blob;

	if (size >= 4 && data[0] == 'M' && data[1] == 'D' &&
	    data[2] == 'M' && data[3] == 'P') {
		// Already an MDMP container: pass through verbatim.
		blob_sz = size;
		blob = (uint8_t *) malloc (blob_sz ? blob_sz : 1);
		if (!blob) {
			return 0;
		}
		memcpy (blob, data, blob_sz);
	} else {
		// Wrap arbitrary fuzz bytes in an MDMP envelope so the mdmp
		// plugin is selected and the string-RVA parsing in sections()
		// gets reached. Header fields after the magic come straight
		// from the fuzz bytes -> stream counts / directory RVAs are
		// fully fuzzer-controlled and unclamped.
		blob_sz = size + 4;
		blob = (uint8_t *) malloc (blob_sz);
		if (!blob) {
			return 0;
		}
		blob[0] = 'M';
		blob[1] = 'D';
		blob[2] = 'M';
		blob[3] = 'P';
		if (size) {
			memcpy (blob + 4, data, size);
		}
	}

	// Open an in-memory file and fill it with the MDMP blob.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) blob_sz);
	RIODesc *desc = r_io_open_nomap (core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		free (blob);
		return 0;
	}
	r_io_use_fd (core->io, desc->fd);
	r_io_write_at (core->io, 0, blob, blob_sz);

	int fd = desc->fd;

	// NEW ROUTE #1: load the bin from the io fd directly (r_bin_load_io),
	// selecting the mdmp plugin -> r_bin_object_new -> r_bin_object_set_items
	// -> cp->sections -> r_str_utf16_to_utf8. This is the anchored path.
	r_bin_load_io (core->bin, fd, 0, 0, 0, 0, NULL);

	// NEW ROUTE #2: rebase through the `obr` command, which calls
	// r_core_bin_rebase -> r_bin_object_set_items again on the already
	// parsed (unvalidated) object. This re-invokes cp->sections along the
	// *other* caller edge in the call graph, exercising the same overread
	// assumption on a path the accepted harnesses never drive.
	r_core_cmd0 (core, "obr 0");

	// NEW ROUTE #3: force a reload of the same fd (r_bin_reload), which
	// re-enters r_bin_load_io for the same buffer, re-building the object
	// and re-running the string-RVA parsing.
	r_bin_reload (core->bin, fd, 0);

	// Clean up the io descriptor we created; the bin object is owned by core.
	r_io_desc_close (desc);
	r_bin_file_delete_all (core->bin);

	free (blob);
	return 0;
}