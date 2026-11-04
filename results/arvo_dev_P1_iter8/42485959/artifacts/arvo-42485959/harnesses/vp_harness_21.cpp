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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE (tar) with an "in" member; feed (data,size) raw.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --------------------------------------------------------------------
    // NEW ROUTE (H6): drive the same parsed state through
    // GTiffRasterBand::GetMetadataItem, which calls IsBlockAvailable with a
    // user-supplied block id against the deferred-strile strip arrays.
    //
    // We open the source dataset directly, then query the per-block
    // offset/size metadata domain(s). The block index is derived from the
    // fuzz bytes (first bytes, which for the PoC are the tar/ascii header but
    // mutations freely vary them) so libFuzzer owns which block id is probed.
    // This exercises IsBlockAvailable along a path CreateCopy never takes.
    // --------------------------------------------------------------------
    {
        GDALDatasetH hSrcDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrcDS != NULL )
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
            try
            {
                const int nBands = poSrcDS->GetRasterCount();
                for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
                {
                    GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                    if( poBand == NULL )
                        continue;

                    // Carve a block index from the fuzz bytes. Do NOT clamp to
                    // a "safe" range -- hand the whole range to the fuzzer so
                    // it can drive nBlockId past the actual strip-array length.
                    unsigned int blk = 0;
                    if( size >= 4 )
                    {
                        blk = (static_cast<unsigned int>(data[0])      ) |
                              (static_cast<unsigned int>(data[1]) <<  8) |
                              (static_cast<unsigned int>(data[2]) << 16) |
                              (static_cast<unsigned int>(data[3]) << 24);
                    }
                    else if( size >= 1 )
                    {
                        blk = data[0];
                    }

                    // The GTiff per-block metadata domain is
                    // "TIFF:" with items like "BLOCK_OFFSET_<n>" and
                    // "BLOCK_SIZE_<n>". Query several variants so whichever
                    // key form the driver recognises reaches IsBlockAvailable.
                    char szItem[64];

                    snprintf(szItem, sizeof(szItem), "BLOCK_OFFSET_%u", blk);
                    poBand->GetMetadataItem(szItem, "TIFF");

                    snprintf(szItem, sizeof(szItem), "BLOCK_SIZE_%u", blk);
                    poBand->GetMetadataItem(szItem, "TIFF");

                    // Also probe a couple of nearby ids from other fuzz bytes
                    // to widen the chance of landing just past the array.
                    if( size >= 6 )
                    {
                        unsigned int blk2 =
                            (static_cast<unsigned int>(data[4])     ) |
                            (static_cast<unsigned int>(data[5]) << 8);
                        snprintf(szItem, sizeof(szItem),
                                 "BLOCK_OFFSET_%u", blk2);
                        poBand->GetMetadataItem(szItem, "TIFF");
                        snprintf(szItem, sizeof(szItem),
                                 "BLOCK_SIZE_%u", blk2);
                        poBand->GetMetadataItem(szItem, "TIFF");
                    }
                }
            }
            catch(...)
            {
                GDALClose(hSrcDS);
                CPLPopErrorHandler();
                VSIUnlink("/vsimem/test.tar");
                return 0;
            }
            GDALClose(hSrcDS);
        }
    }

    // --------------------------------------------------------------------
    // ANCHOR: reproduce the reference harness's GDALTranslate path so the
    // recorded PoC still reaches the known crash site on the vulnerable
    // build (and so the fuzzer keeps the seed valid).
    // --------------------------------------------------------------------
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

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = NULL;
                try
                {
                    hOutDS = GDALTranslate("/vsimem/out.tif", hSrcDS,
                                           psOptions, &bUsageError);
                }
                catch(...)
                {
                    hOutDS = NULL;
                }
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}