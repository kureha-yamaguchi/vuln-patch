#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0 || size > (1u << 16))
		return 0;

	/* Keep the reference harness's bytes-to-API mapping intact:
	   a NUL-terminated copy of the raw fuzz bytes, no re-encoding. */
	char *str = malloc(size + 1);
	if (!str) return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* ---------------------------------------------------------------
	 * EXPLORE BEFORE ANCHOR.
	 *
	 * Route the SAME input shape through espeak_TextToPhonemes, a public
	 * entry point the existing set never walks. Per the call graph,
	 * espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8, i.e. it reaches the
	 * SAME faulting region but WITHOUT going through SpeakNextClause /
	 * Synthesize. So the stack to any fault in the UTF-8 decoder differs
	 * from the recorded crash, which is what makes this harness add new
	 * evidence rather than re-find the known overflow.
	 *
	 * espeak_TextToPhonemes advances *textptr through the buffer; we drain
	 * it fully so the decoder is driven right up to end-of-buffer, which
	 * is precisely the condition the vulnerable bounds checks mishandle
	 * for truncated multibyte lead bytes.
	 * --------------------------------------------------------------- */
	{
		const char *tp = str;
		const void *textptr = (const void *)tp;
		int guard = 0;
		/* phonememode: IPA output, keep ties/stress bits modest */
		int phmode = 0x02; /* separate phonemes with space */
		while (textptr != NULL && *(const char *)textptr != 0 && guard < 4096) {
			const char *ph = espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, phmode);
			(void)ph;
			guard++;
		}
	}

	/* ---------------------------------------------------------------
	 * METAMORPHIC ORACLE.
	 *
	 * For pure-ASCII input the UTF-8 string decoder and the 8-bit decoder
	 * must yield identical codepoint streams, hence identical phoneme
	 * output. A fix that merely papered over the end-of-buffer overflow by
	 * changing how truncated bytes are consumed (rather than fixing the
	 * bound) can desynchronise these two paths on ASCII boundaries. We
	 * only assert this where the input is ASCII (no byte >= 0x80), so the
	 * two decoders are genuinely required to agree; non-ASCII is skipped to
	 * avoid false positives.
	 * --------------------------------------------------------------- */
	int ascii_only = 1;
	for (size_t i = 0; i < size; i++) {
		if (data[i] >= 0x80 || data[i] == 0) { ascii_only = 0; break; }
	}

	if (ascii_only) {
		char buf_utf8[256];
		char buf_8bit[256];
		buf_utf8[0] = 0;
		buf_8bit[0] = 0;

		const char *tp1 = str;
		const void *p1 = (const void *)tp1;
		const char *ph1 = espeak_TextToPhonemes(&p1, espeakCHARS_UTF8, 0x02);
		if (ph1) {
			strncpy(buf_utf8, ph1, sizeof(buf_utf8) - 1);
			buf_utf8[sizeof(buf_utf8) - 1] = 0;
		}

		const char *tp2 = str;
		const void *p2 = (const void *)tp2;
		const char *ph2 = espeak_TextToPhonemes(&p2, espeakCHARS_8BIT, 0x02);
		if (ph2) {
			strncpy(buf_8bit, ph2, sizeof(buf_8bit) - 1);
			buf_8bit[sizeof(buf_8bit) - 1] = 0;
		}

		if (strcmp(buf_utf8, buf_8bit) != 0) {
			fprintf(stderr,
			        "[oracle:ascii_decoder_divergence] UTF-8 vs 8BIT phonemisation "
			        "disagree on pure-ASCII input: utf8=\"%s\" 8bit=\"%s\"\n",
			        buf_utf8, buf_8bit);
			abort();
		}
	}

	/* ---------------------------------------------------------------
	 * ANCHOR LAST.
	 *
	 * Finally drive the recorded PoC's own path: espeak_Synth ->
	 * espeak_ng_Synthesize -> sync_espeak_Synth -> Synthesize ->
	 * SpeakNextClause -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8. On the vulnerable
	 * build the known overflow fires here; on the fixed build everything
	 * above has already run and contributed coverage.
	 * --------------------------------------------------------------- */
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}