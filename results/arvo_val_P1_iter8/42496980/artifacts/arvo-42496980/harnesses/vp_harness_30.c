#include "config.h"

#include <stdint.h>
#include <stdlib.h>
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* make sure a voice/translator is loaded so translator->encoding
		   is valid before Synthesize decodes anything */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	/* Keep this path off the dictionary/word-translation stage that produces
	   the unrelated use-after-free / stack-overflow crashes: turn punctuation
	   announcement off so AnnouncePunctuation's heavy path isn't the focus,
	   and rely on SSML so the '<' lookahead (the real root cause) is taken. */
	espeak_SetParameter(espeakPUNCTUATION, 0, 0);

	/* ROUTE H6: drive the SAME PoC bytes through the UCS-2 / 16-bit decoder
	   (string_decoder_getc_* sibling with the identical unchecked *current
	   read) by encoding the input as espeakCHARS_16BIT.

	   The reference harness maps (data,size) -> NUL-terminated byte string and
	   passes it with size+1.  We preserve that mapping but widen each byte to a
	   16-bit code unit, so the PoC "<w" becomes the UCS-2 sequence 0x003c 0x0077
	   followed by a single 0x0000 terminator.  The 16-bit decoder reads 2 bytes
	   per *current access; a truncated SSML tag at the buffer end makes
	   ReadClause's post-EOF GetC over-read past this 16-bit buffer. */

	size_t ncells = size + 1;            /* one terminator cell */
	uint16_t *buf16 = (uint16_t *)malloc(ncells * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < size; i++)
		buf16[i] = (uint16_t)data[i];    /* widen each fuzz byte to UCS-2 */
	buf16[size] = 0x0000;                /* UCS-2 NUL terminator */

	/* espeakSSML enables the '<'/'&' lookahead branches that call GetC()
	   past end; espeakCHARS_16BIT selects the UCS-2 decoder getc. No
	   espeakPHONEMES to keep the phoneme-input path out of the way. */
	unsigned int synth_flags = espeakCHARS_16BIT | espeakSSML | espeakENDPAUSE;

	/* size is in bytes for the 16-bit buffer */
	espeak_ng_Synthesize((const void *)buf16,
	                     ncells * sizeof(uint16_t),
	                     0, POS_CHARACTER, 0,
	                     synth_flags, NULL, NULL);

	free(buf16);
	return 0;
}