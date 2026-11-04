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

// H4: drive Lerc2::ReadTile<T> for a NON-Byte T (comprFlag==0 raw copy).
//
// Strategy: splice the fuzz bytes into a raw Lerc2 blob but FORCE the header
// data-type (dt) field to a non-Byte type so LERC_Band::Decompress dispatches
// to Decode<float/double/int16/...>, instantiating the raw-copy branch of
// ReadTile<T> that copies sizeof(T) per valid pixel with no byte budget.
//
// The container is a raw ".lrc2"/Lerc2 blob, opened by the MRF raw-LERC path.
// We then drive the decode through a PUBLIC entry point that none of the
// accepted harnesses use: GDALGetRasterStatistics (-> ComputeStatistics ->
// GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Decode<T> ->
// ReadTiles -> ReadTile<T>), instead of GDALChecksumImage.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        done = true;
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
    }
}

// Lerc2 raw header layout (as parsed by Lerc2::GetHeaderInfo):
//   char[6]  : "Lerc2 "
//   int      : version
//   unsigned : checksum (version >= 3)   -- we use version 2 to avoid it
//   int      : nRows
//   int      : nCols
//   int      : numValidPixel
//   int      : microBlockSize
//   int      : blobSize
//   int      : dt  (DataType enum)
//   double   : maxZError
//   double   : zMin
//   double   : zMax
// The exact offsets vary between library revisions, so rather than hand-build
// a fully valid header from scratch (which would just re-create the PoC), we
// take the fuzzer-provided bytes as the raw blob and surgically overwrite only
// the dt field region with a non-Byte type drawn from the fuzz input. This
// keeps the recorded PoC a viable seed (its header bytes stay in place) while
// letting mutation + the forced dt push execution into Decode<non-Byte T>.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Require the Lerc2 magic so we stay in the target dialect and reach the
    // Lerc2 (not Lerc1) branch of LERC_Band::Decompress.
    static const char kMagic[] = "Lerc2 ";
    // Build a working copy we can patch.
    size_t blobLen = size;
    unsigned char *blob = (unsigned char *)VSIMalloc(blobLen + 1);
    if (!blob)
        return 0;
    memcpy(blob, data, blobLen);
    blob[blobLen] = 0;

    // Force the magic so mutated inputs keep selecting the Lerc2 path.
    memcpy(blob, kMagic, 6);

    // Carve the forced data type from a fuzz byte (give libFuzzer the full
    // range; we only map it onto the set of non-Byte Lerc2 data types).
    // Lerc2 DataType enum order (from the library):
    //   DT_Char=0, DT_Byte=1, DT_Short=2, DT_UShort=3, DT_Int=4,
    //   DT_UInt=5, DT_Float=6, DT_Double=7
    // We pick among the non-Byte types to exercise ReadTile<T> for wide T.
    static const int kNonByteDt[] = { 2, 3, 4, 5, 6, 7 };
    int dtSel = kNonByteDt[ data[6] % (int)(sizeof(kNonByteDt)/sizeof(int)) ];

    // The dt field is a 4-byte int following the fixed header prefix. Its exact
    // byte offset depends on the version field. We read the version from the
    // blob (little-endian int right after the 6-byte magic) and compute the
    // offset accordingly, matching the two common layouts (v<3: no checksum,
    // v>=3: a 4-byte checksum after version).
    int version = 0;
    memcpy(&version, blob + 6, sizeof(int));

    // offset of dt (little-endian) relative to start of blob:
    //   magic(6) + version(4) [+ checksum(4) if version>=3]
    //   + nRows(4) + nCols(4) + numValidPixel(4) + microBlockSize(4)
    //   + blobSize(4)  -> then dt
    size_t off = 6 + 4;
    if (version >= 3)
        off += 4;
    off += 4 /*nRows*/ + 4 /*nCols*/ + 4 /*numValidPixel*/
         + 4 /*microBlockSize*/ + 4 /*blobSize*/;

    if (off + (int)sizeof(int) <= blobLen)
    {
        int dtVal = dtSel;
        memcpy(blob + off, &dtVal, sizeof(int));
    }

    // Hand the blob to GDAL via /vsimem; TAKE_OWNERSHIP=FALSE so we keep it.
    const char *fname = "/vsimem/h4_lerc2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(blob),
        static_cast<vsi_l_offset>(blobLen), FALSE);
    if (!fp)
    {
        VSIFree(blob);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand)
                continue;

            // Guard against absurd block sizes so we stay fast.
            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hBand, &nBX, &nBY);
            if (nBY <= 0 || nBX > 10 * 1024 * 1024 / (nBY ? nBY : 1))
                continue;

            // NEW ROUTE #1: ComputeStatistics via GDALGetRasterStatistics
            // (bForce=1, bApproxOK=0). None of the accepted harnesses call
            // this public entry point; it reaches GetLockedBlockRef ->
            // IReadBlock -> Decode<T> -> ReadTiles -> ReadTile<T> and so
            // exercises the raw-copy branch for the forced non-Byte T.
            double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
            GDALGetRasterStatistics(hBand, /*bApproxOK=*/0, /*bForce=*/1,
                                    &dfMin, &dfMax, &dfMean, &dfStdDev);

            // NEW ROUTE #2: histogram with force, another distinct public
            // consumer that funnels through the same block-read path with a
            // different buffer-walking loop.
            GUIntBig anHist[32];
            memset(anHist, 0, sizeof(anHist));
            GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 32, anHist,
                                     /*bIncludeOutOfRange=*/1,
                                     /*bApproxOK=*/0, NULL, NULL);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // Reclaim the /vsimem entry and our buffer (we retained ownership).
    VSIUnlink(fname);
    VSIFree(blob);
    return 0;
}