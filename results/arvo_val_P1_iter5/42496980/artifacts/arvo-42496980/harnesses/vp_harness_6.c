#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * H7 route: reach Synthesize() -> SpeakNextClause -> TranslateClause ->
 * ReadClause -> GetC -> text_decoder_getc -> string_decoder_getc_utf_8
 * through the sibling public entry points that no accepted harness uses:
 *   - espeak_ng_SynthesizeMark  (sync_espeak_Synth_Mark)
 *   - espeak_ng_SpeakKeyName    (sync_espeak_Key -> Synthesize / sync_espeak_Char)
 *   - espeak_ng_SpeakCharacter  (sync_espeak_Char -> Synthesize, SSML-wrapped)
 * The main input keeps the reference harness' bytes-to-API mapping
 * (NUL-terminated copy of the fuzz bytes, size+1, UTF8|PHONEMES|SSML).
 */

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(constuint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Carve one selector byte that picks which sibling entry point to
	 * drive first; give the fuzzer the whole range. The rest is payload. */
	uint8_t selector = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* NUL-terminated copy of the payload, same construction as the
	 * reference harness: copy raw bytes, append a terminator. */
	char *str = malloc(plen + 1);
	if (!str)
		return 0;
	if (plen)
		memcpy(str, payload, plen);
	str[plen] = 0;

	switch (selector & 0x03) {
	case 0: {
		/* Route: espeak_ng_SpeakCharacter -> sync_espeak_Char -> Synthesize.
		 * Build a wchar from the leading payload bytes so a truncated
		 * multibyte lead can be fed as a character code. The library
		 * wraps it into text and drives the same decoder/getc path. */
		wchar_t ch = 0;
		if (plen >= 1) ch |= (wchar_t)payload[0];
		if (plen >= 2) ch |= (wchar_t)payload[1] << 8;
		if (plen >= 3) ch |= (wchar_t)payload[2] << 16;
		espeak_ng_SpeakCharacter(ch);
		break;
	}
	case 1: {
		/* Route: espeak_ng_SpeakKeyName -> sync_espeak_Key -> Synthesize.
		 * The key name string is fed to the same clause/decoder path. */
		espeak_ng_SpeakKeyName(str);
		break;
	}
	case 2: {
		/* Route: espeak_ng_SynthesizeMark -> sync_espeak_Synth_Mark ->
		 * Synthesize. Same decoder path, different public entry with an
		 * index-mark argument. */
		espeak_ng_SynthesizeMark((const void *)str, plen + 1,
		                         NULL, 0, synth_flags, NULL, NULL);
		break;
	}
	default: {
		/* Route: explicit-size synchronous synthesis via the ng API.
		 * Keeps the PoC bytes-to-API mapping but through a different
		 * entry than espeak_Synth. */
		espeak_ng_Synthesize((const void *)str, plen + 1, 0,
		                     POS_CHARACTER, 0, synth_flags, NULL, NULL);
		break;
	}
	}

	free(str);
	return 0;
}