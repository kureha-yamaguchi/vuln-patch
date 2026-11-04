#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void DoInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    if( size < 8 )
        return 0;

    // Carve fuzzer-controlled block coordinates from the first bytes.
    // Give libFuzzer the whole range: these are the controlling fields that
    // determine the nBlockId passed into IsBlockAvailable via GetMetadataItem.
    // We do NOT clamp them to "safe" values.
    uint32_t xBlockReq;
    uint32_t yBlockReq;
    memcpy(&xBlockReq, data, 4);
    memcpy(&yBlockReq, data + 4, 4);

    // The remainder is the archive payload, mapped exactly like the reference
    // harness: a FUZZER_FRIENDLY_ARCHIVE tar in /vsimem, opened via /vsitar.
    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(payload)),
        payloadLen, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        VSIUnlink("/vsimem/test.tar");
        CPLPopErrorHandler();
        return 0;
    }

    if( hSrcDS == NULL )
    {
        VSIUnlink("/vsimem/test.tar");
        CPLPopErrorHandler();
        return 0;
    }

    try
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();

        if( nBands >= 1 )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(1);
            if( poBand != NULL )
            {
                // Determine a modest number of block positions to probe.
                // We derive candidate block coordinates from fuzzer bytes and
                // deliberately allow large values so that the block id handed
                // to IsBlockAvailable can exceed the deferred-strile array
                // length (the root cause under test).
                int nBlockXSize = 0;
                int nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);

                // Build a set of candidate (x,y) block coords. The TIFF GTiff
                // GetMetadataItem path parses "BLOCK_OFFSET_<x>_<y>" and
                // "BLOCK_SIZE_<x>_<y>" in the "TIFF" domain and calls
                // IsBlockAvailable with the id computed from these coords.
                uint32_t xs[4];
                uint32_t ys[4];
                xs[0] = xBlockReq;
                ys[0] = yBlockReq;
                xs[1] = xBlockReq & 0xFFFF;   // moderate magnitude
                ys[1] = yBlockReq & 0xFFFF;
                xs[2] = xBlockReq & 0xFF;     // small magnitude, likely in range
                ys[2] = yBlockReq & 0xFF;
                xs[3] = xBlockReq ^ yBlockReq; // combined
                ys[3] = (xBlockReq >> 1) ^ (yBlockReq >> 1);

                for( int i = 0; i < 4; ++i )
                {
                    // Keep ids within int range for the GTiff id computation,
                    // but still allow large values that may exceed the strip
                    // array length populated by the deferred-strile fill.
                    unsigned ux = xs[i] % 0x7FFFFFFFu;
                    unsigned uy = ys[i] % 0x7FFFFFFFu;

                    char szOffset[128];
                    char szSize[128];
                    snprintf(szOffset, sizeof(szOffset),
                             "BLOCK_OFFSET_%u_%u", ux, uy);
                    snprintf(szSize, sizeof(szSize),
                             "BLOCK_SIZE_%u_%u", ux, uy);

                    // These calls route into GTiffRasterBand::GetMetadataItem
                    // which calls poGDS->IsBlockAvailable(nBlockId, ...).
                    const char* pszOff =
                        poBand->GetMetadataItem(szOffset, "TIFF");
                    const char* pszSz =
                        poBand->GetMetadataItem(szSize, "TIFF");
                    (void)pszOff;
                    (void)pszSz;
                }

                // Also exercise additional bands if present, with the same
                // fuzzer-driven coordinates, so separate planar configs reach
                // the per-band block id path too.
                for( int b = 2; b <= nBands && b <= 4; ++b )
                {
                    GDALRasterBand* poB = poSrcDS->GetRasterBand(b);
                    if( poB == NULL )
                        continue;
                    unsigned ux = xBlockReq % 0x7FFFFFFFu;
                    unsigned uy = yBlockReq % 0x7FFFFFFFu;
                    char szOffset[128];
                    snprintf(szOffset, sizeof(szOffset),
                             "BLOCK_OFFSET_%u_%u", ux, uy);
                    const char* pszOff =
                        poB->GetMetadataItem(szOffset, "TIFF");
                    (void)pszOff;
                }
            }
        }
    }
    catch(...)
    {
        try { GDALClose(hSrcDS); } catch(...) {}
        VSIUnlink("/vsimem/test.tar");
        CPLPopErrorHandler();
        return 0;
    }

    try { GDALClose(hSrcDS); } catch(...) {}
    VSIUnlink("/vsimem/test.tar");
    CPLPopErrorHandler();
    return 0;
}