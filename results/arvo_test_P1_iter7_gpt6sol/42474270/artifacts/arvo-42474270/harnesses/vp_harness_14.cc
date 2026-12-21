#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char uri[128];
	if (snprintf(uri, sizeof(uri), "malloc://%zu", size) >= sizeof(uri)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	if (r_core_file_open(core, uri, R_PERM_R | R_PERM_W, 0)) {
		r_io_write_at(core->io, 0, data, size);
		r_core_cmd0(core, "oba 0");
		r_core_cmd0(core, "ia");
	}

	r_core_free(core);
	return 0;
}