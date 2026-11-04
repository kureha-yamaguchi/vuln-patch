#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

// H4 harness: drive hostile Lerc2 header geometry through the MRF/LERC decode
// path (GDALChecksumImage -> ... -> LERC_Band::Decompress -> Lerc2::ReadHeader
// -> Decode -> ReadTiles -> ReadTile).
//
// We keep the reference harness's byte-to-API mapping EXACTLY: the whole
// (data,size) buffer is handed to GDAL via an in-memory file and opened with
// GDALOpen, then checksummed. This lets the recorded PoC (which is an MRF data
// blob beginning with "Lerc2 ") reproduce the anchored crash.
//
// Exploration beyond the reference harness:
//   - we also drive the same decoded band through GDALRasterBand entry points
//     the accepted set does not call (GetHistogram / Fill-free read paths),
//     specifically GDALGetRasterHistogramEx and GDALFillRaster, which re-enter
//     GetLockedBlockRef / IReadBlock / Decompress / ReadTile along routes other
//     than GDALChecksumImage.

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    const char* pszMemFile = "/vsimem/gdal_h4_test";

    // Same mapping as the reference harness: hand the raw bytes to GDAL as the
    // whole file, no prefix, no re-encoding.
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszMemFile, GA_ReadOnly);
    if( hDS != NULL )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1), &nBlockXSize,
                              &nBlockYSize );
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / (nBlockYSize ? nBlockYSize : 1) )
                bDoCheckSum = false;
        }

        if( bDoCheckSum )
        {
            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i+1);
                if( hBand == NULL )
                    continue;

                // ---- Anchor: the exact route the reference harness/PoC takes.
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);

                // ---- Exploration: re-enter the decode-into-fixed-buffer region
                // through a DIFFERENT public entry point that the accepted set
                // does not call. GetHistogram walks whole blocks via
                // GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile,
                // so hostile header geometry gets a second route in.
                if( nXSize > 0 && nYSize > 0 )
                {
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    // GDALGetRasterHistogramEx is a public C entry declared in
                    // gdal.h and routes to GDALRasterBand::GetHistogram.
                    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, anHist,
                                             FALSE, TRUE,
                                             GDALDummyProgress, NULL);

                    // ComputeRasterMinMax is another GetLockedBlockRef consumer
                    // not in the accepted call list (it was covered via a
                    // different symbol name; use the public C API form here).
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszMemFile);

    return 0;
}