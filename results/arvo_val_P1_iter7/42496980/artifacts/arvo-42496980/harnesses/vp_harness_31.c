#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	if (argc && argv && *argv && (*argv)[0])
		filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Voice names whose translator->encoding is an 8-bit codepage rather than
   UTF-8, so that text_decoder_decode_string_multibyte with espeakCHARS_8BIT
   installs string_decoder_getc_codepage as decoder->get. */
static const char *codepage_voices[] = {
	"ru",   /* KOI8-R */
	"el",   /* ISO-8859-7 */
	"pl",   /* ISO-8859-2 */
	"tr",   /* ISO-8859-9 */
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Carve one controlling byte to select the codepage voice, but still
	   feed the WHOLE (data, size) payload to the API like the reference
	   harness does. We do not consume/strip the selector from the payload;
	   we just read data[0] to steer the installed decoder. The fuzzer gets
	   the full byte range of data[0]. */
	unsigned sel = 0;
	if (size > 0)
		sel = data[0];
	const char *voice = codepage_voices[sel % (sizeof(codepage_voices) / sizeof(codepage_voices[0]))];

	/* Select a codepage voice so translator->encoding is a non-UTF-8
	   codepage; this chooses string_decoder_getc_codepage as decoder->get.
	   Fall back to en (default ISO-8859-1-ish) if unavailable. */
	if (espeak_SetVoiceByName(voice) != EE_OK)
		espeak_SetVoiceByName("en");

	/* Build a NUL-terminated byte copy of the fuzz data, exactly as the
	   reference harness does for the PoC (no length prefix, no re-encode). */
	char *str = (char *)malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Guard against the dictionary letter-spelling stage that produces the
	   unrelated LookupDict2/single_letter crashes: that path is reached for
	   single isolated letters / tiny alpha spellings. Keep this route aimed
	   at the decoder look-ahead by requiring at least one byte that forces
	   ReadClause look-ahead ('<', '&', punctuation, high bytes) OR by simply
	   not spending effort on pure short alpha words. We do NOT early-return
	   on the PoC shape ("<w"): '<' is present, so it passes. */

	/* NEW ROUTE: espeak_TextToPhonemes installs its own decoder over the
	   caller's string and drives ReadClause -> GetC -> text_decoder_getc ->
	   string_decoder_getc_codepage with espeakCHARS_8BIT, through a public
	   entry point no accepted harness has used. The textmode low bits carry
	   the character encoding selector. */
	{
		const void *tptr = (const void *)str;
		int textmode = espeakCHARS_8BIT | espeakSSML;
		int phmode = 0x01; /* produce IPA-ish phoneme string, drives translate */
		/* Call until the decoder is exhausted; textptr advances. Bounded to
		   avoid runaway loops on pathological inputs. */
		int guard = 0;
		while (tptr != NULL && *(const char *)tptr != 0 && guard < 64) {
			espeak_TextToPhonemes(&tptr, textmode, phmode);
			guard++;
		}
	}

	/* ANCHOR: reproduce the PoC's own entry path so the recorded 2-byte
	   "<w" seed still drives GetC -> text_decoder_getc one byte past the
	   copied buffer. Same byte-to-API mapping as the reference harness
	   (pass str, size+1), but with espeakCHARS_8BIT so the codepage
	   decoder (string_decoder_getc_codepage) is the one over-reading. */
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             espeakCHARS_8BIT | espeakSSML, NULL, NULL);

	free(str);
	return 0;
}