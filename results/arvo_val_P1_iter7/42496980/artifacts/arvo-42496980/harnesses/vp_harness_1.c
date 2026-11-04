#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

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
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* ---- Anchor: keep the reference harness's byte->API mapping so the
	   recorded 2-byte PoC ("<w") remains a valid seed. This drives the
	   UTF-8 decoder path ReadClause->GetC->string_decoder_getc_utf_8. ---- */
	{
		int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
		char *str = malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	/* ---- H2: string_decoder_getc_wchar ----
	   Install the wchar_t decoder (espeakCHARS_WCHAR) so that
	   text_decoder_decode_string_multibyte picks the wchar_t ->get and
	   ReadClause's look-ahead GetC()s dereference *decoder->current on a
	   wchar_t buffer. A fix that only hardened the UTF-8 / char* copy path
	   would miss the 4-byte over-read here.

	   We build the wchar_t container directly from the fuzz bytes: no
	   transcoding, raw memcpy of the fuzz payload into a wchar_t array, then
	   a terminating L'\0'. The fuzzer owns the wchar content; the mutations
	   of the PoC decide which look-ahead trigger ('<', '&', punctuation,
	   newline) lands at the very end of the buffer. */
	{
		/* number of complete wchar_t units carryable from the fuzz data */
		size_t nwide = size / sizeof(wchar_t);
		/* allocate one extra slot for the terminator */
		wchar_t *wbuf = malloc((nwide + 1) * sizeof(wchar_t));
		if (wbuf) {
			if (nwide)
				memcpy(wbuf, data, nwide * sizeof(wchar_t));
			wbuf[nwide] = 0;

			/* size argument: byte length including terminator.
			   position_type POS_CHARACTER, position 0, end 0 — give the
			   library the raw whole range; do not clamp to "safe" values. */
			unsigned int wflags = espeakCHARS_WCHAR | espeakSSML | espeakPHONEMES;
			espeak_Synth((const void *)wbuf,
			             (nwide + 1) * sizeof(wchar_t),
			             0, POS_CHARACTER, 0,
			             wflags, NULL, NULL);

			free(wbuf);
		}
	}

	return 0;
}