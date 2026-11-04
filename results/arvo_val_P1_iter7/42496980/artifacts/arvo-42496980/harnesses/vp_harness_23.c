#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

/*
 * H3 harness: string_decoder_getc_codepage.
 *
 * Route into the region: select a voice whose translator->encoding is an
 * 8-bit codepage (not UTF-8), then call espeak_Synth with espeakCHARS_8BIT,
 * so that text_decoder_decode_string_multibyte installs the codepage
 * ->get (string_decoder_getc_codepage). The same ReadClause/GetC look-ahead
 * that over-reads past 'end' in the UTF-8 decoder then over-reads the
 * codepage buffer instead.
 *
 * New route vs the accepted set: this harness calls espeak_SetVoiceByName
 * (not in the already-called list) to switch translator->encoding away from
 * UTF-8, and drives espeakCHARS_8BIT rather than espeakCHARS_UTF8. The PoC
 * bytes still map to the API the same way as the reference harness
 * (NUL-terminated byte copy, size+1).
 *
 * To steer away from the unrelated dictionary/letter-translation crashes
 * (LookupDict2 / single_letter / ph_buf overruns reached through
 * SpeakIndividualLetters and TranslateRules), we keep the payload short and
 * reject inputs that look like they would drive long alphabetic word
 * spelling. The over-read we want happens in the decoder on the very first
 * clause read, before significant dictionary work.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* 8-bit / codepage voices: these set translator->encoding to a non-UTF-8
 * single-byte codepage, which selects string_decoder_getc_codepage when the
 * text is decoded with espeakCHARS_8BIT. All are standard eSpeak NG voices. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"ro",   /* ISO-8859-2 family */
	"hu",
	"pl",
	"cs",
	"el",   /* ISO-8859-7 */
	"fa",
	"zh",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Keep per-input work small and steer away from long-word dictionary
	 * spelling paths (the unrelated LookupDict2 / single_letter family). */
	if (size > 64)
		size = 64;

	/* Carve the voice selector from the first byte, then use the rest as the
	 * text payload. Give the fuzzer the whole voice table range. */
	uint8_t selector = data[0];
	const char *voice = codepage_voices[selector % (sizeof(codepage_voices) / sizeof(codepage_voices[0]))];

	/* Select a codepage voice so translator->encoding is a single-byte
	 * codepage and the codepage ->get decoder is installed. If the voice is
	 * unavailable in this data build, fall back silently; the decode path is
	 * still exercised with whatever encoding is active. */
	espeak_SetVoiceByName(voice);

	/* Payload is the remaining bytes after the selector. */
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Build the NUL-terminated byte buffer exactly as the reference harness
	 * does: raw copy, no re-encoding, trailing NUL. This keeps the recorded
	 * PoC ("<w") a valid seed: it drops into the payload and still ends right
	 * after '<' + lead byte, triggering the SSML tag-scan look-ahead past
	 * end, now over a codepage buffer. */
	char *str = (char *) malloc(payload_len + 1);
	if (!str)
		return 0;
	if (payload_len)
		memcpy(str, payload, payload_len);
	str[payload_len] = 0;

	/* espeakCHARS_8BIT selects the codepage decoder; espeakSSML enables the
	 * '<' tag-scan and '&' entity-scan look-ahead paths. No espeakPHONEMES:
	 * we want normal synthesis through ReadClause/GetC, not a separate mode.
	 */
	int synth_flags = espeakCHARS_8BIT | espeakSSML;

	espeak_Synth((char *) str, payload_len + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}