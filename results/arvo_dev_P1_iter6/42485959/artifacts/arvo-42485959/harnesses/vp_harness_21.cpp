#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- ANCHOR: keep the reference harness's byte-to-API mapping exactly. ---
    // The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE whose "in" member is the
    // crafted TIFF. We expose the whole (data,size) buffer as a tar in /vsimem
    // and open /vsitar//vsimem/test.tar/in, identically to gdal_translate_fuzzer.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // --- NEW ROUTE (H3): drive the same parsed deferred-strile TIFF
            // through GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y","TIFF")
            // and ("BLOCK_SIZE_x_y","TIFF"), which index nBlockId into the
            // possibly-undersized td_stripoffset / td_stripbytecount arrays via
            // IsBlockAvailable --- a caller the CreateCopy fix did not cover.

            // Carve block coordinates from the fuzz tail (AFTER the archive
            // bytes that the anchor needs intact). Give libFuzzer the full
            // range: do NOT clamp these to in-bounds values; that is the whole
            // point -- we want nBlockId (derived from x + y*nBlocksPerRow) to
            // run past the allocated strip arrays.
            unsigned int cx = 0, cy = 0;
            if( size >= 8 )
            {
                // Use the last 8 bytes so we don't disturb the archive header
                // / TIFF fields that steer the dialect.
                const uint8_t* tail = data + size - 8;
                cx = (static_cast<unsigned int>(tail[0])) |
                     (static_cast<unsigned int>(tail[1]) << 8) |
                     (static_cast<unsigned int>(tail[2]) << 16) |
                     (static_cast<unsigned int>(tail[3]) << 24);
                cy = (static_cast<unsigned int>(tail[4])) |
                     (static_cast<unsigned int>(tail[5]) << 8) |
                     (static_cast<unsigned int>(tail[6]) << 16) |
                     (static_cast<unsigned int>(tail[7]) << 24);
            }

            // Build a modest set of candidate (x,y) pairs: the raw carved pair
            // (unbounded, may be huge -> exercises the >= tdir_count and
            // >= nStripArrayAlloc branches and the realloc sizing), plus a few
            // derived-from-image-geometry pairs that sit just at/over the edge
            // of what td_nstrips expects.
            int nBlocksX = 1, nBlocksY = 1;
            {
                GDALRasterBand* poB = poSrcDS->GetRasterBand(1);
                int nBXS = 0, nBYS = 0;
                poB->GetBlockSize(&nBXS, &nBYS);
                if( nBXS > 0 ) nBlocksX = (nXSize + nBXS - 1) / nBXS;
                if( nBYS > 0 ) nBlocksY = (nYSize + nBYS - 1) / nBYS;
            }

            struct { unsigned int x; unsigned int y; } cand[6];
            int nCand = 0;
            cand[nCand].x = cx; cand[nCand].y = cy; nCand++;
            // Just past the last in-geometry block row/col.
            cand[nCand].x = static_cast<unsigned int>(nBlocksX);
            cand[nCand].y = static_cast<unsigned int>(nBlocksY); nCand++;
            cand[nCand].x = static_cast<unsigned int>(nBlocksX) + (cx & 0xFFFF);
            cand[nCand].y = static_cast<unsigned int>(nBlocksY) + (cy & 0xFFFF); nCand++;
            cand[nCand].x = cx & 0xFFFFF; cand[nCand].y = 0; nCand++;
            cand[nCand].x = 0; cand[nCand].y = cy & 0xFFFFF; nCand++;
            cand[nCand].x = cx & 0xFFF; cand[nCand].y = cy & 0xFFF; nCand++;

            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                for( int i = 0; i < nCand; ++i )
                {
                    char szName[128];

                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%u_%u", cand[i].x, cand[i].y);
                    // GTiffRasterBand::GetMetadataItem parses x,y, computes
                    // nBlockId and calls IsBlockAvailable(nBlockId,...).
                    poBand->GetMetadataItem(szName, "TIFF");

                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%u_%u", cand[i].x, cand[i].y);
                    poBand->GetMetadataItem(szName, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}