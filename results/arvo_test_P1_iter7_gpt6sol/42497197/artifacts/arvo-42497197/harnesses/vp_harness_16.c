#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static char *filepath;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	char dotted[160] = {0};
	char *original;
	size_t used = 0;
	size_t i;
	size_t copied = 0;

	if (size > 4096)
		return 0;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Take the dotted-abbreviation route first. Only ASCII letters and
	 * digits enter this scaffold, so malformed UTF-8 cannot divert this
	 * call into the unrelated ReadClause decoder overread. */
	memcpy(dotted, "A.B.C.", 6);
	used = 6;
	for (i = 0; i < size; ++i) {
		uint8_t c = data[i];
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
			dotted[used++] = (char)c;
			dotted[used++] = '.';
			break;
		}
	}
	dotted[used++] = ' ';

	for (i = 0; i < size && copied < 32; ++i) {
		uint8_t c = data[i];
		if (!((c >= 'A' && c <= 'Z') ||
		      (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9')))
			continue;
		if (copied != 0 && copied % 4 == 0)
			dotted[used++] = ' ';
		dotted[used++] = (char)c;
		++copied;
	}
	dotted[used] = '\0';
	espeak_Synth(dotted, used + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/* Preserve the reference target's byte-for-byte input and API flags.
	 * Extra zeroed allocation after its terminator keeps a short UTF-8
	 * decoder lookahead within the allocation without changing the text. */
	original = malloc(size + 33);
	if (original == NULL)
		return 0;
	memcpy(original, data, size);
	memset(original + size, 0, 33);
	espeak_Synth(original, size + 1, 0, POS_CHARACTER, 0,
	             flags, NULL, NULL);
	free(original);

	return 0;
}