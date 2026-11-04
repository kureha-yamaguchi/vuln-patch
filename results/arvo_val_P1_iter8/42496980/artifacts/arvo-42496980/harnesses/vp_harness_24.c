#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's byte-to-API mapping EXACTLY:
	 * copy the fuzz bytes into a NUL-terminated buffer, no prefix consumed,
	 * no re-encoding. The recorded PoC "<w" must reach the decoder unchanged. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* NEW ROUTE: espeak_TextToPhonemes is a distinct public entry point
	 * that no accepted harness drives with this input shape. It creates its
	 * own decoder via create_text_decoder + text_decoder_decode_string_multibyte
	 * and calls TranslateClause -> ReadClause -> GetC -> text_decoder_getc ->
	 * string_decoder_getc_utf_8, the faulting frame. SSML is not honoured by
	 * this entry (option_ssml is set only by the Synthesize path), so the
	 * '<' / '&' lookahead paths and the punctuation lookahead in ReadClause
	 * are exercised on plain-text terms, reaching the same unchecked
	 * post-EOF *current read without going through SpeakNextClause's
	 * voice-change / teardown logic (which produced the unrelated UAFs).
	 *
	 * espeak_TextToPhonemes advances *textptr; loop until it becomes NULL,
	 * which is the documented contract and drives every clause through the
	 * decoder. We cap iterations so a pathological input can't stall. */
	const void *textptr = (const void *)str;
	int textmode = espeakCHARS_UTF8;      /* UTF-8 decoder: string_decoder_getc_utf_8 */
	int phonememode = 0x02;               /* IPA/phoneme separators; value irrelevant to decoder bounds */

	int guard = 0;
	while (textptr != NULL && guard < 64) {
		/* The return pointer is owned by the library; do not free it. */
		const char *phons = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phons;
		guard++;
	}

	free(str);
	return 0;
}