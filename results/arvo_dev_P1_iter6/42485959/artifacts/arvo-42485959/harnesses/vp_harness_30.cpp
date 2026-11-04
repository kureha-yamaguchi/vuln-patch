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

// Drive every band of the source dataset through direct block reads /
// RasterIO. For a GTiff whose BitsPerSample < 8, the read path goes through
// GTiffOddBitsBand::IReadBlock -> GTiffDataset::IsBlockAvailable with a
// nBlockId derived from image dimensions / block size, indexing the possibly
// undersized deferred-strile arrays. This is H5: a route into IsBlockAvailable
// that the CreateCopy/CopyWholeRaster fix did not harden.
static void ExerciseOddBitsReadPath(GDALDatasetH hSrcDS)
{
    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nBands = poSrcDS->GetRasterCount();
    const int nXSize = poSrcDS->GetRasterXSize();
    const int nYSize = poSrcDS->GetRasterYSize();

    if( nBands <= 0 || nXSize <= 0 || nYSize <= 0 )
        return;

    // Cap total work so the fuzzer stays fast and we don't explode memory on
    // a legitimately-huge (but valid) raster.
    if( static_cast<int64_t>(nXSize) * nYSize > 16 * 1024 * 1024 )
        return;

    for( int iBand = 1; iBand <= nBands; ++iBand )
    {
        GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        int nBlockXSize = 0;
        int nBlockYSize = 0;
        poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
        if( nBlockXSize <= 0 || nBlockYSize <= 0 )
            continue;

        const int nBlocksPerRow =
            (nXSize + nBlockXSize - 1) / nBlockXSize;
        const int nBlocksPerCol =
            (nYSize + nBlockYSize - 1) / nBlockYSize;
        if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
            continue;

        // Walk every block id for this band: each ReadBlock dispatches to the
        // band-class IReadBlock (odd-bits for NBITS<8 data), which calls
        // IsBlockAvailable(nBlockId) indexing the deferred strip arrays.
        const int64_t nTotalBlocks =
            static_cast<int64_t>(nBlocksPerRow) * nBlocksPerCol;
        if( nTotalBlocks > 4 * 1024 * 1024 )
            continue;

        for( int iY = 0; iY < nBlocksPerCol; ++iY )
        {
            for( int iX = 0; iX < nBlocksPerRow; ++iX )
            {
                GDALRasterBlock* poBlock =
                    poBand->GetLockedBlockRef(iX, iY, TRUE);
                if( poBlock != NULL )
                    poBlock->DropLock();
            }
        }

        // Also drive the coverage-status path, which is the exact PoC frame
        // (IGetDataCoverageStatus -> IsBlockAvailable) but reached here as a
        // read-only query rather than via CopyWholeRaster.
        poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize, 0, NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: exact byte-to-API mapping of the reference harness. ----
    // The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE tar; feed it unchanged.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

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
        // ---- New route (H5), run BEFORE the anchored CreateCopy path. ----
        // On the FIXED build (no CreateCopy crash) this whole function runs,
        // so the fuzzer gets to explore the odd-bits / direct-read route into
        // IsBlockAvailable from the parsed state of every mutated input.
        ExerciseOddBitsReadPath(hSrcDS);
    }

    // ---- Anchored CreateCopy path (same as reference harness mode). ----
    if( papszArgv != NULL && hSrcDS != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hOutDS =
                GDALTranslate("/vsimem/out", hSrcDS, psOptions, NULL);
            if( hOutDS != NULL )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }
    }

    if( hSrcDS != NULL )
        GDALClose(hSrcDS);

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out");

    return 0;
}