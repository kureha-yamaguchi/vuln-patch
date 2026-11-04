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

// H2: drive CPLJsonObject::operator[](const CPLString&) / the JSON label tree
// built from the ISIS3 label, by opening the archive member 'in' and then
// walking all metadata (the label-derived JSON) via the public metadata API.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the exact bytes-to-API mapping of the reference harness: the whole
    // input is a FUZZER_FRIENDLY_ARCHIVE tar image mounted in /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the 'in' member directly: for an ISIS3 label this builds the
    // CPLJsonObject tree from the parsed (attacker-controlled) label.
    GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hDS != nullptr )
    {
        // Walk every metadata domain and item. The ISIS3 driver stores its
        // label/JSON under dedicated metadata domains; reading them exercises
        // the CPLJsonObject node indexing (operator[]) and value extraction
        // paths on label structure derived from the file.
        char** papszDomains = GDALGetMetadataDomainList(hDS);
        if( papszDomains != nullptr )
        {
            for( int iDom = 0; papszDomains[iDom] != nullptr; ++iDom )
            {
                const char* pszDomain = papszDomains[iDom];
                char** papszMD = GDALGetMetadata(hDS, pszDomain);
                if( papszMD != nullptr )
                {
                    for( int i = 0; papszMD[i] != nullptr; ++i )
                    {
                        // Round-trip each key back through GetMetadataItem,
                        // forcing a key-based lookup into the JSON tree.
                        char* pszKey = nullptr;
                        const char* pszValue =
                            CPLParseNameValue(papszMD[i], &pszKey);
                        if( pszKey != nullptr )
                        {
                            GDALGetMetadataItem(hDS, pszKey, pszDomain);
                            CPLFree(pszKey);
                        }
                        (void)pszValue;
                    }
                }
            }
            CSLDestroy(papszDomains);
        }

        // Also hit the default domain explicitly and a couple of ISIS3-specific
        // domains that back onto the label JSON, plus synthetic keys carved
        // from the fuzz bytes so unexpected keys reach operator[] with values
        // that may violate the "key exists / storage is large enough" assumption.
        const char* kDomains[] = { "", "json:ISIS3", "json:PDS4",
                                   "IMAGE_STRUCTURE", "SUBDATASETS", nullptr };
        for( int d = 0; kDomains[d] != nullptr; ++d )
        {
            (void)GDALGetMetadata(hDS, kDomains[d]);

            if( size > 0 )
            {
                // Carve a key string from the input itself so the fuzzer can
                // drive arbitrary / out-of-structure keys into the lookup.
                size_t nKeyLen = (static_cast<size_t>(data[0]) & 0x3F);
                if( nKeyLen > size - 1 )
                    nKeyLen = (size > 1) ? (size - 1) : 0;
                char* pszKey = static_cast<char*>(malloc(nKeyLen + 1));
                if( pszKey != nullptr )
                {
                    memcpy(pszKey, data + 1, nKeyLen);
                    // Strip embedded NULs so the whole key is seen.
                    for( size_t j = 0; j < nKeyLen; ++j )
                        if( pszKey[j] == '\0' ) pszKey[j] = '_';
                    pszKey[nKeyLen] = '\0';
                    GDALGetMetadataItem(hDS, pszKey, kDomains[d]);
                    free(pszKey);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}