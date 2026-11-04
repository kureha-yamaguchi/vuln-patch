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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same byte-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE placed in-memory and the "in" member is opened as
    // the source dataset. We do NOT consume any prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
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
                // H6 route: GTiffRasterBand::GetMetadataItem for the
                // per-block offset/size metadata domain. The query key encodes
                // a block coordinate (x,y), whose derived nBlockId is fed to
                // IsBlockAvailable. We let the fuzzer own the block coordinates
                // by carving them from the input tail, giving libFuzzer the
                // full integer range so it can drive nBlockId past the actual
                // (deferred-strile) strip array length.
                //
                // The GTiff metadata domains that reach IsBlockAvailable via
                // GetMetadataItem are the TIFF block offset/size domains:
                //   domain "TIFF"   name "BLOCK_OFFSET_<x>_<y>"
                //   domain "TIFF"   name "BLOCK_SIZE_<x>_<y>"

                // Carve two block coordinates from the tail of the input,
                // so the PoC seed still opens cleanly and later mutations
                // vary the queried block id.
                unsigned int bx = 0, by = 0;
                if( size >= 8 )
                {
                    const uint8_t* tail = data + size - 8;
                    bx = (static_cast<unsigned int>(tail[0])      ) |
                         (static_cast<unsigned int>(tail[1]) <<  8) |
                         (static_cast<unsigned int>(tail[2]) << 16) |
                         (static_cast<unsigned int>(tail[3]) << 24);
                    by = (static_cast<unsigned int>(tail[4])      ) |
                         (static_cast<unsigned int>(tail[5]) <<  8) |
                         (static_cast<unsigned int>(tail[6]) << 16) |
                         (static_cast<unsigned int>(tail[7]) << 24);
                }

                // A small set of candidate block coordinates: zero, the
                // carved value, and a handful of large ones to push nBlockId
                // beyond the deferred strip-array length.
                const unsigned int candX[] = {
                    0u, bx, bx & 0xFFFFu, 0x7FFFFFFEu, 0xFFFFu, 1024u
                };
                const unsigned int candY[] = {
                    0u, by, by & 0xFFFFu, 0x7FFFFFFEu, 0xFFFFu, 1024u
                };

                for( unsigned int iy = 0; iy < sizeof(candY)/sizeof(candY[0]); ++iy )
                {
                    for( unsigned int ix = 0; ix < sizeof(candX)/sizeof(candX[0]); ++ix )
                    {
                        char szName[64];

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_OFFSET_%u_%u", candX[ix], candY[iy]);
                        const char* v1 =
                            poBand->GetMetadataItem(szName, "TIFF");
                        (void)v1;

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_SIZE_%u_%u", candX[ix], candY[iy]);
                        const char* v2 =
                            poBand->GetMetadataItem(szName, "TIFF");
                        (void)v2;
                    }
                }

                // Also exercise other bands if present (planar-separate
                // configs give a different nBlockId offset).
                for( int b = 2; b <= nBands && b <= 4; ++b )
                {
                    GDALRasterBand* poB = poSrcDS->GetRasterBand(b);
                    if( poB == NULL )
                        continue;
                    char szName[64];
                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%u_%u", bx & 0xFFFFu, by & 0xFFFFu);
                    (void)poB->GetMetadataItem(szName, "TIFF");
                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%u_%u", bx & 0xFFFFu, by & 0xFFFFu);
                    (void)poB->GetMetadataItem(szName, "TIFF");
                }
            }
        }
    }
    catch (...)
    {
        GDALClose(hSrcDS);
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    GDALClose(hSrcDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}