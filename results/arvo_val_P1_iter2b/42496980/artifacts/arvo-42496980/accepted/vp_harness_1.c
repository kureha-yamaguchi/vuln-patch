#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * Root-cause probe: the UTF-8 string decoder (string_decoder_getc_utf_8)
 * dereferences decoder->current without checking it against decoder->end.
 * ReadClause/GetC keep calling GetC() after the decoder is already at EOF
 * (e.g. while scanning an unterminated SSML tag "<w", an "&entity",
 * or the trailing c2 = GetC() before the Eof() check). Each extra call
 * reads one byte past the exact-sized heap copy.
 *
 * Route 1 (anchor): the same bytes-to-API mapping as the reference harness.
 * Route 2: the same buffer through espeak_Synth with different flag and
 *          position combinations. These drive the skip_characters,
 *          end_character_position and non-phoneme-mode branches of ReadClause.
 * Route 3: the same buffer through espeak_TextToPhonemes. That function
 *          reaches TranslateClause -> ReadClause -> GetC without going
 *          through Synthesize.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	(void) argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

static char *dup_input(const uint8_t *data, size_t size)
{
	/* Exact-size allocation, like the reference harness, so ASan sees any
	 * read past the terminating NUL. */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return NULL;
	if (size)
		memcpy(str, data, size);
	str[size] = 0;
	return str;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	char *str;

	/* Route 1: anchor, identical mapping to the reference harness. */
	str = dup_input(data, size);
	if (!str)
		return 0;
	espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML, NULL, NULL);
	free(str);

	/* Route 2: same bytes with other flag and position combinations.
	 * The choices are derived from input content without consuming bytes,
	 * so the payload stays byte-identical. */
	{
		unsigned int sel = 0;
		size_t i;
		for (i = 0; i < size && i < 8; i++)
			sel = sel * 31u + data[i];
		sel ^= (unsigned int)size;

		unsigned int flags_variants[4] = {
			espeakCHARS_UTF8 | espeakSSML,
			espeakCHARS_UTF8 | espeakSSML | espeakENDPAUSE,
			espeakCHARS_UTF8 | espeakPHONEMES,
			espeakCHARS_UTF8,
		};
		espeak_POSITION_TYPE ptypes[3] = { POS_CHARACTER, POS_WORD, POS_SENTENCE };

		unsigned int flags = flags_variants[sel & 3];
		espeak_POSITION_TYPE pt = ptypes[(sel >> 2) % 3];
		unsigned int position = (size > 0) ? (unsigned int)((sel >> 4) % (size + 1)) : 0;
		unsigned int end_position = ((sel >> 12) & 1) ? (unsigned int)(size / 2 + 1) : 0;

		str = dup_input(data, size);
		if (str) {
			espeak_Synth(str, size + 1, position, pt, end_position,
			             flags, NULL, NULL);
			free(str);
		}

		/* A plain SSML pass with no position skipping, exercising the
		 * "<tag" and "&entity" scanning loops in non-phoneme mode. */
		str = dup_input(data, size);
		if (str) {
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
			free(str);
		}
	}

	/* Route 3: TextToPhonemes. It drives TranslateClause -> ReadClause ->
	 * GetC on the same exact-sized buffer, with no Synthesize involved. */
	str = dup_input(data, size);
	if (str) {
		const void *textptr = str;
		int iter = 0;
		while (textptr != NULL && iter < 256) {
			const char *ph = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, 0);
			(void) ph;
			iter++;
		}
		free(str);
	}

	return 0;
}