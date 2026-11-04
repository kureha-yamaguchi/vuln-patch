#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

/* OSS-Fuzz init hook: capture the data path like the reference harness */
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

	/* Keep the reference harness's bytes->string mapping verbatim:
	   copy (data,size) into a NUL-terminated buffer, no re-encoding. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* ROUTE 1 (the new one, run FIRST so it executes on the fixed build):
	   espeak_TextToPhonemes drives TranslateClause -> ReadClause -> GetC ->
	   text_decoder_getc -> string_decoder_getc_utf_8 directly, NOT through
	   SpeakNextClause/Synthesize. This is a distinct caller of the crash
	   region that no accepted harness exercises.

	   espeak_TextToPhonemes takes a pointer-to-pointer and advances it over
	   the consumed text; we iterate so the whole buffer is decoded clause by
	   clause, which keeps GetC pulling bytes through the UTF-8 decoder. */
	int textmode = espeakCHARS_UTF8;
	int phonememode = 0; /* IPA off, no ties; plain phoneme string */

	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && guard < 256) {
		const char *phons = espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phons;
		/* espeak_TextToPhonemes returns and leaves *textptr at the next
		   clause start (or NULL when done). Break if it stalls. */
		guard++;
		if (phons == NULL && textptr == NULL)
			break;
		/* If no forward progress is guaranteed by the API, the NULL textptr
		   above is the normal termination; loop guard bounds any surprise. */
	}

	/* ROUTE 2 (the anchor): drive the SAME bytes through the recorded PoC's
	   original path so the known crash remains reachable on the vulnerable
	   build. Same flags/mapping as the reference harness. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}