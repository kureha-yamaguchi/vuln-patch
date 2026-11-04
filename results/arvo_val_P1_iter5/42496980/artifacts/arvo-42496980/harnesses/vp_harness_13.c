#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_ng_InitializePath(filepath);
		espeak_ng_Initialize(NULL);
		espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the PoC bytes-to-API mapping: the whole (data,size) buffer is the
	 * text, NUL-terminated, same as the reference harness. We route it through
	 * a DIFFERENT public entry point: espeak_ng_SynthesizeMark, which drives
	 * sync_espeak_Synth_Mark -> Synthesize -> SpeakNextClause -> TranslateClause
	 * -> ReadClause -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8.
	 * This is a path no accepted harness has walked (plain espeak_Synth uses
	 * sync_espeak_Synth, not sync_espeak_Synth_Mark). */

	size_t n = size;
	char *str = (char *)malloc(n + 1);
	if (!str)
		return 0;
	if (n)
		memcpy(str, data, n);
	str[n] = 0;

	/* H4: steer the decoder toward the 3-byte (0xE0) UTF-8 branch. The first
	 * byte of the fuzz input selects whether we append a trailing lead byte
	 * that lands near end-of-buffer, exercising the off-by-one bound in the
	 * 0xE0 / 0xC0 / 0xF0 cases. The fuzzer owns these control bytes; we do
	 * not clamp them to safe values. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	unsigned int uid = 0;

	/* Primary new route: synthesize-with-mark over the raw buffer. */
	espeak_ng_SynthesizeMark(str, n + 1, "m", 0, synth_flags, &uid, NULL);

	free(str);

	/* Secondary: if the fuzzer gives us at least one byte, build a tiny buffer
	 * whose last two bytes are 0xE0 + one tail byte carved from the input, and
	 * drive it through the same mark route. This places a 3-byte UTF-8 lead at
	 * end-of-buffer so the 0xE0 branch's `current + 2 >= end` off-by-one can
	 * read past end along the sync_espeak_Synth_Mark path. */
	if (size >= 1) {
		unsigned char tail = data[size - 1];
		char small[3];
		small[0] = (char)0xE0;
		small[1] = (char)tail;
		small[2] = 0;
		/* size passed as 2 (the two meaningful bytes, excluding NUL) so the
		 * decoder's end is computed near the trailing lead byte. */
		espeak_ng_SynthesizeMark(small, 2, "m", 0, synth_flags, &uid, NULL);
	}

	return 0;
}