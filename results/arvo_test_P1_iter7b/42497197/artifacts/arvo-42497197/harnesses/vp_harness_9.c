#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: LookupLetter.
 *
 * Route into the region: espeak_Synth (the anchor the PoC was shaped for),
 * but we force the input into the "spell this word out letter by letter"
 * path by wrapping the fuzz bytes in an SSML <say-as> construct, so the
 * synthesizer goes through SpeakIndividualLetters -> TranslateLetter ->
 * LookupLetter for each (possibly multibyte) character.  LookupLetter builds
 * single_letter[10] with utf8_out() and writes single_letter[len+2] /
 * single_letter[3+len] assuming len fits the fixed buffer; a multibyte /
 * high-codepoint letter from the text makes that unchecked-length assumption
 * observable, and it also feeds an under-bounded word into TranslateRules ->
 * MatchRule -> IsLetterGroup.
 *
 * This differs from the accepted set: no accepted harness drives the
 * individual-letter spelling path via <say-as interpret-as="characters">,
 * and we steer away from espeak_TextToPhonemes (which SEGVs with no voice)
 * and from feeding the raw PoC straight into the UTF-8 decoder over-read.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		/* Point espeak-ng at its own data dir, exactly like the
		 * reference harness, so espeak_Initialize does not exit(). */
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Must select a voice so 'translator' is non-NULL. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work bounded. */
	if (size > 4096)
		size = 4096;

	/*
	 * Build the SSML container in the harness: a fixed say-as header that
	 * makes the library take the "spell out individual characters" branch
	 * (SpeakIndividualLetters), then splice the raw fuzz bytes verbatim as
	 * the content to be spelled.  The fuzz bytes keep their original
	 * bytes-to-API mapping (UTF-8 text payload, no re-encoding), so the
	 * seeded PoC remains a valid input; mutations that yield multibyte /
	 * high-codepoint sequences exercise LookupLetter's fixed single_letter
	 * buffer and the under-bounded word handed on to IsLetterGroup.
	 */
	static const char hdr[] = "<say-as interpret-as=\"characters\">";
	static const char ftr[] = "</say-as>";
	const size_t hlen = sizeof(hdr) - 1;
	const size_t flen = sizeof(ftr) - 1;

	size_t total = hlen + size + flen;
	char *str = (char *)malloc(total + 1);
	if (str == NULL)
		return 0;

	memcpy(str, hdr, hlen);
	if (size > 0)
		memcpy(str + hlen, data, size);
	memcpy(str + hlen + size, ftr, flen);
	str[total] = 0;

	/*
	 * Pass the full allocated content length (total) to espeak_Synth; the
	 * buffer has a NUL at str[total], so the decoder never reads past the
	 * allocation (avoids the unrelated string_decoder over-read).
	 */
	int synth_flags = espeakCHARS_UTF8 | espeakSSML;
	espeak_Synth((char *)str, total, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}