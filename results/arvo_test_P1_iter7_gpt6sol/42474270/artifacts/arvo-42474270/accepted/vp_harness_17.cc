#include <stdio.h>
#include <r_core.h>

#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 7) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Preserve the reference harness's mapping of the PoC into the binary API.
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);

	// A Microsoft template introducer and name precede the fuzz-controlled
	// type component. The second name omits its closing @ when requested.
	const char codes[] = {'H', 'D', 'M', 'N'};
	char name[32];
	const char prefix[] = "??$T@";
	std::memcpy(name, prefix, sizeof(prefix) - 1);
	size_t pos = sizeof(prefix) - 1;
	name[pos++] = codes[data[0] & 3];
	for (size_t i = 0, count = 1 + (data[2] & 3); i < count; ++i) {
		name[pos++] = codes[data[3 + i] & 3];
	}
	name[pos] = '\0';

	r_core_cmd0(r, "e bin.demangle=true");
	RBinFile *bf = r_core_bin_cur(r);
	if (bf && bf->o && bf->o->info) {
		bf->o->info->lang = "msvc";
		Sdb *db = sdb_new0();
		if (db) {
			char complete[32];
			std::memcpy(complete, name, pos);
			std::memcpy(complete + pos, "@@YAXXZ", sizeof("@@YAXXZ"));
			char *result = r_bin_filter_name(bf, db, 0, complete);
			if (result && result != complete) {
				std::free(result);
			}

			// On the recorded seed this remains unterminated after the type
			// codes; mutations can supply the delimiter instead.
			if (!(data[1] & 1)) {
				name[pos++] = '@';
				name[pos] = '\0';
			}
			result = r_bin_filter_name(bf, db, 1, name);
			if (result && result != name) {
				std::free(result);
			}
			sdb_free(db);
		}
	}

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
	return 0;
}