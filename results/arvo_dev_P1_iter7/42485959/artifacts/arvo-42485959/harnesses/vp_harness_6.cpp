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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- Anchor: feed the PoC bytes to the API exactly as the reference
    // harness does. The PoC is a FUZZER_FRIENDLY_ARCHIVE tar containing an
    // "in" member (the crafted TIFF) and optionally a cmd.txt. We open the
    // "in" member as a GTiff source; for the odd-bits (NBITS) route we then
    // drive band reads which reach GTiffOddBitsBand::IReadBlock ->
    // IsBlockAvailable.

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Build translate args exactly like the reference harness (bounded output).
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fp)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // ---------------------------------------------------------------
        // ROUTE H3: GTiffOddBitsBand::IReadBlock -> IsBlockAvailable.
        //
        // When the source band has an odd BitsPerSample (NBITS not a byte
        // multiple), the GTiff driver instantiates GTiffOddBitsBand, whose
        // IReadBlock is a distinct caller of IsBlockAvailable. We reach it
        // via an ordinary read of each block of each band. The nBlockId is
        // derived from block geometry; a crafted TIFF whose declared strip
        // count tags exceed the actually allocated strile arrays lets the
        // index run past the heap allocation (same root cause as the PoC,
        // different caller than the coverage-query path).
        //
        // Keep per-input work small and bounded: only read a limited number
        // of blocks so the harness itself cannot OOM through churn.
        // ---------------------------------------------------------------
        const int nBands = poSrcDS->GetRasterCount();
        if( nBands > 0 && nBands < 64 )
        {
            // Check whether any band advertises a non-byte NBITS: this is the
            // signal the odd-bits band code path is in effect. We still drive
            // the reads regardless (the generic read path is also a valid
            // IsBlockAvailable caller), but we prioritise odd-bits bands.
            const int nMaxBlocksPerBand = 256; // hard cap to avoid OOM/churn

            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                if( nXBlocks <= 0 || nYBlocks <= 0 )
                    continue;

                // Allocate a block buffer of the correct size (never let the
                // library read into an undersized buffer).
                const GDALDataType eDT = poBand->GetRasterDataType();
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    nDTSize = 1;
                const size_t nBufSize =
                    static_cast<size_t>(nBXSize) * nBYSize * nDTSize;
                if( nBufSize == 0 || nBufSize > (16u * 1024u * 1024u) )
                    continue;

                void* pBuf = VSIMalloc(nBufSize);
                if( pBuf == NULL )
                    continue;

                int nRead = 0;
                for( int iY = 0; iY < nYBlocks && nRead < nMaxBlocksPerBand;
                     ++iY )
                {
                    for( int iX = 0;
                         iX < nXBlocks && nRead < nMaxBlocksPerBand; ++iX )
                    {
                        // ReadBlock -> IReadBlock (odd-bits variant when NBITS
                        // set) -> IsBlockAvailable. This is the H3 route.
                        poBand->ReadBlock(iX, iY, pBuf);
                        ++nRead;
                    }
                }

                VSIFree(pBuf);
            }

            // Also exercise the coverage-status query (another caller of
            // IsBlockAvailable) for the first band to give the fuzzer a
            // second route from the same parsed state. Bounded to the full
            // raster extent once.
            GDALRasterBand* poBand0 = poSrcDS->GetRasterBand(1);
            if( poBand0 != NULL )
            {
                const int nXS = poBand0->GetXSize();
                const int nYS = poBand0->GetYSize();
                if( nXS > 0 && nYS > 0 && nXS < 100000 && nYS < 100000 )
                {
                    double dfPct = 0.0;
                    poBand0->GetDataCoverageStatus(0, 0, nXS, nYS, 0, &dfPct);
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}