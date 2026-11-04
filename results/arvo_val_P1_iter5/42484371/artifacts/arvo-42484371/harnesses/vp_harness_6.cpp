#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Route H5: raw Lerc2 blob -> GDALOpen -> (NEW ROUTE) GDALRasterIO full-block
// read, which drives GDALRasterBand::IRasterIO -> GetLockedBlockRef ->
// GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
// Lerc2::ReadMask.  We deliberately carve the mask-controlling tail of the blob
// (numValidPixel / numBytesMask / RLE stream) so the fuzzer exercises ReadMask's
// unbounded-cursor assumption, instead of re-finding the recorded ReadTile crash.

#define MEM_FILENAME "/vsimem/lerc_h5_test"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void OneTimeInit()
{
    static bool done = false;
    if (done) return;
    done = true;
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OneTimeInit();

    // Must at least carry a Lerc2 header; keep the PoC mapping: the whole blob
    // is handed to GDAL byte-for-byte, no re-encoding, no length prefix.
    if (size < 16 || size > (16 * 1024 * 1024))
        return 0;

    // The PoC begins with the ASCII tag "Lerc2 ".  To keep the recorded PoC a
    // valid seed we pass (data,size) through verbatim; libFuzzer mutations of the
    // header fields (nRows/nCols/numValidPixel/numBytesMask/RLE) are exactly what
    // drive ReadMask off the end of the (tinfo.size+3) tile buffer.  We do NOT
    // clamp any of those controlling fields.
    //
    // We still anchor the dialect: if the mutation destroyed the "Lerc2" magic,
    // nudge it back so the fuzzer stays inside the Lerc2 branch of
    // LERC_Band::Decompress (GetHeaderInfo succeeds) rather than falling into the
    // Lerc1 fallback, which is a different sibling (H7).
    static const char kMagic[] = "Lerc2 ";
    const size_t kMagicLen = 6; // "Lerc2 " without the NUL

    uint8_t *blob = static_cast<uint8_t *>(VSIMalloc(size));
    if (!blob)
        return 0;
    memcpy(blob, data, size);

    // Re-assert the magic so we remain in the Lerc2 code path (ReadMask lives
    // there).  Leave every other header/mask byte to the fuzzer.
    if (size >= kMagicLen)
        memcpy(blob, kMagic, kMagicLen);

    VSILFILE *fp = VSIFileFromMemBuffer(MEM_FILENAME, blob, size, TRUE /*take ownership*/);
    if (!fp)
    {
        VSIFree(blob);
        return 0;
    }
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXAll = GDALGetRasterXSize(hDS);
        const int nYAll = GDALGetRasterYSize(hDS);

        if (nBands > 0 && nXAll > 0 && nYAll > 0)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            // Guard against absurd allocation sizes (keep the harness fast and
            // avoid self-inflicted OOM that is counted against us).
            if (nBlockXSize > 0 && nBlockYSize > 0 &&
                (static_cast<GIntBig>(nBlockXSize) * nBlockYSize) <= (4 * 1024 * 1024))
            {
                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    nDTSize = 1;

                // NEW ROUTE: issue a plain full-block RasterIO read.  This goes
                // GDALRasterIO -> RasterIO -> IRasterIO -> GetLockedBlockRef ->
                // GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress ->
                // Lerc2::Decode -> Lerc2::ReadMask, a call order the accepted
                // checksum-based harness does not perform (it reads one scanline
                // at a time through GDALChecksumImage; here we read the whole
                // block in one IRasterIO request, taking the packed fast-path in
                // GDALRasterBand::IRasterIO).
                int nReadX = std::min(nBlockXSize, nXAll);
                int nReadY = std::min(nBlockYSize, nYAll);
                if (nReadX < 1) nReadX = 1;
                if (nReadY < 1) nReadY = 1;

                size_t nBufBytes =
                    static_cast<size_t>(nReadX) * nReadY * nDTSize;
                if (nBufBytes > 0 && nBufBytes <= (16 * 1024 * 1024))
                {
                    void *pBuf = VSIMalloc(nBufBytes);
                    if (pBuf)
                    {
                        // Read full-raster-width block (packed) -> triggers
                        // IReadBlock -> Decompress -> Decode -> ReadMask.
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadX, nReadY,
                                     pBuf, nReadX, nReadY,
                                     eDT, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(MEM_FILENAME);
    return 0;
}