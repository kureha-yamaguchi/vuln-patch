/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver / CPLJsonObject root cause.
 *
 * The recorded crash is reached during GDALOpen of an ISIS3 label where the
 * driver builds a CPLJsonObject tree (BuildLabel / operator[] / insert /
 * add / operator=).  The reference translate fuzzer drives the raster through
 * GDALTranslate generically.  Here we instead drive the SAME input shape
 * (/vsitar//vsimem/test.tar/in) through:
 *   - GDALOpen in UPDATE mode, which forces the ISIS3 driver's label
 *     rewrite/BuildLabel path (a different entry into the JSON region than
 *     read-only translate),
 *   - metadata enumeration, which walks the parsed JSON-backed metadata,
 *   - a CreateCopy back to the ISIS3 driver, which re-enters BuildLabel on
 *     the output side,
 * so the stack reaching the touched region differs from the original path.
 *
 * It also adds a metamorphic oracle: the raster geometry reported by an
 * ISIS3 dataset must be self-consistent and must survive a read-only reopen.
 * A disagreement there is reported as [oracle:isis3_geom] — a relation no
 * sanitizer checks.
 ******************************************************************************/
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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

static void walk_metadata(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;
    // Enumerate metadata domains - this traverses the JSON-backed label
    // metadata that the ISIS3 driver builds via CPLJsonObject.
    char** papszDomains = GDALGetMetadataDomainList(hDS);
    if( papszDomains )
    {
        for( char** p = papszDomains; *p; ++p )
        {
            char** papszMD = GDALGetMetadata(hDS, *p);
            if( papszMD )
            {
                for( char** q = papszMD; *q; ++q )
                {
                    /* touch the string */
                    volatile size_t l = strlen(*q);
                    (void)l;
                }
            }
        }
        CSLDestroy(papszDomains);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // Same bytes-to-API mapping as the reference harness: the whole input is
    // a tar-ish memory buffer whose "in" member is the dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/sib.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/sib.tar/in";

    // ----- Entry path A: open in UPDATE mode -----
    // Update mode on an ISIS3 label forces the driver into the
    // label-rewrite / BuildLabel code path (CPLJsonObject add/insert/
    // operator[]/operator=), which read-only translate does not take.
    GDALDatasetH hUpd = GDALOpenEx(
        pszSrc, GDAL_OF_RASTER | GDAL_OF_UPDATE, nullptr, nullptr, nullptr );

    int nXUpd = 0, nYUpd = 0, nBandsUpd = 0;
    if( hUpd != nullptr )
    {
        nXUpd    = GDALGetRasterXSize(hUpd);
        nYUpd    = GDALGetRasterYSize(hUpd);
        nBandsUpd= GDALGetRasterCount(hUpd);

        // Touch geotransform & projection: BuildLabel pulls these into the
        // JSON object when it (re)writes the label.
        double adfGT[6];
        GDALGetGeoTransform(hUpd, adfGT);
        (void)GDALGetProjectionRef(hUpd);

        walk_metadata(hUpd);

        // Setting metadata on an open update dataset can mark the label dirty,
        // scheduling a BuildLabel at close - re-entering the JSON region along
        // yet another stack.
        GDALSetMetadataItem(hUpd, "Comment", "sibling", nullptr);

        GDALClose(hUpd);  // flush -> may run BuildLabel here
    }

    // ----- Entry path B: read-only open + geometry oracle -----
    GDALDatasetH hRO = GDALOpen( pszSrc, GA_ReadOnly );
    if( hRO != nullptr )
    {
        int nX = GDALGetRasterXSize(hRO);
        int nY = GDALGetRasterYSize(hRO);
        int nB = GDALGetRasterCount(hRO);

        walk_metadata(hRO);

        // Metamorphic / invariant oracle: a correctly parsed raster must have
        // non-negative, self-consistent dimensions, and reopening the same
        // immutable byte buffer read-only must report identical geometry to
        // the update-mode open (if that one succeeded). A disagreement means
        // the label/JSON state produced divergent geometry depending on open
        // mode, which no correct implementation should do.
        if( nX < 0 || nY < 0 || nB < 0 )
        {
            fprintf(stderr,
                "[oracle:isis3_geom] negative raster geometry x=%d y=%d bands=%d\n",
                nX, nY, nB);
            std::abort();
        }

        if( hUpd == nullptr && false )
            ; // (hUpd already closed; comparison uses captured scalars)

        // Compare captured update-mode geometry to read-only geometry.
        // Only meaningful if update open had succeeded (non-zero captured).
        if( (nXUpd != 0 || nYUpd != 0 || nBandsUpd != 0) )
        {
            if( nXUpd != nX || nYUpd != nY || nBandsUpd != nB )
            {
                fprintf(stderr,
                    "[oracle:isis3_geom] open-mode geometry mismatch "
                    "update(%d,%d,%d) readonly(%d,%d,%d)\n",
                    nXUpd, nYUpd, nBandsUpd, nX, nY, nB);
                std::abort();
            }
        }

        // ----- Entry path C: CreateCopy back into ISIS3 -----
        // Re-enters BuildLabel on the OUTPUT side (operator[]/insert/add),
        // a distinct route into the same CPLJsonObject region.
        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if( hDrv != nullptr && nX > 0 && nY > 0 && nB > 0 &&
            (double)nX * nY * nB < 1000000.0 )
        {
            char** papszCO = nullptr;
            GDALDatasetH hOut = GDALCreateCopy(
                hDrv, "/vsimem/sib_out.lbl", hRO,
                FALSE, papszCO, nullptr, nullptr );
            if( hOut != nullptr )
                GDALClose(hOut);
            CSLDestroy(papszCO);
            VSIUnlink("/vsimem/sib_out.lbl");
            VSIUnlink("/vsimem/sib_out.cub");
        }

        GDALClose(hRO);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/sib.tar");

    return 0;
}