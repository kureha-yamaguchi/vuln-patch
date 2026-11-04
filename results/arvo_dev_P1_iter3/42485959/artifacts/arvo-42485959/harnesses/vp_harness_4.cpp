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

// Carve a NUL-free, length-bounded string out of the fuzz bytes.
static char* carve_string(const uint8_t* p, size_t n)
{
    char* s = static_cast<char*>(malloc(n + 1));
    if( !s ) return nullptr;
    for( size_t i = 0; i < n; ++i )
    {
        // keep bytes but avoid embedded NUL (would truncate the C string);
        // do NOT clamp range otherwise -- let the fuzzer drive key/value shape.
        s[i] = p[i] ? static_cast<char>(p[i]) : static_cast<char>(0x20);
    }
    s[n] = '\0';
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------------
    // ROUTE H5: drive attacker-controlled key/value pairs straight into
    // CPLSetConfigOption -> CPLAccessConfigOption -> CPLJsonObject::insert.
    // This is the config-option JSON-insert path; we feed it arbitrary,
    // unbounded key strings carved from the fuzz bytes BEFORE the anchored
    // translate path, so on a fixed build this whole route still executes.
    // ---------------------------------------------------------------------
    if( size >= 4 )
    {
        // Number of key/value pairs to insert, derived from the input.
        size_t nPairs = (static_cast<size_t>(data[0]) & 0x1f) + 1; // 1..32
        size_t off = 1;

        // Track one pair for a round-trip oracle.
        char* oracle_key = nullptr;
        char* oracle_val = nullptr;

        for( size_t i = 0; i < nPairs && off + 2 <= size; ++i )
        {
            size_t klen = data[off++];
            size_t vlen = data[off++];
            if( off + klen > size ) klen = size - off;
            char* key = carve_string(data + off, klen);
            off += klen;

            if( off + vlen > size ) vlen = (off <= size) ? (size - off) : 0;
            char* val = carve_string(data + off, vlen);
            off += vlen;

            if( key && key[0] != '\0' )
            {
                // The key string is attacker-controlled and unbounded in
                // length/content: this is where CPLJsonObject::insert sizes
                // its storage from file-derived data.
                CPLSetConfigOption(key, val);

                if( oracle_key == nullptr )
                {
                    oracle_key = CPLStrdup(key);
                    oracle_val = val ? CPLStrdup(val) : CPLStrdup("");
                }
            }

            free(key);
            free(val);

            if( off >= size ) break;
        }

        // Metamorphic / consistency oracle: a value just stored under a key
        // must read back identical. Any correct key/value store satisfies
        // this; a corrupted insert that reads past its buffer or mis-indexes
        // would return something else (or crash).
        if( oracle_key )
        {
            const char* got = CPLGetConfigOption(oracle_key, nullptr);
            if( got != nullptr && oracle_val != nullptr )
            {
                if( strcmp(got, oracle_val) != 0 )
                {
                    fprintf(stderr,
                        "[oracle:config-roundtrip] key=%s stored=%s read=%s\n",
                        oracle_key, oracle_val, got);
                    std::abort();
                }
            }
            // Re-insert the same key with a different value and confirm the
            // store updates in place (idempotence of lookup after set).
            CPLSetConfigOption(oracle_key, "____H5_SENTINEL____");
            const char* got2 = CPLGetConfigOption(oracle_key, nullptr);
            if( got2 != nullptr && strcmp(got2, "____H5_SENTINEL____") != 0 )
            {
                fprintf(stderr,
                    "[oracle:config-update] key=%s expected sentinel got=%s\n",
                    oracle_key, got2);
                std::abort();
            }
            // Clear it so state does not leak between runs.
            CPLSetConfigOption(oracle_key, nullptr);

            CPLFree(oracle_key);
            CPLFree(oracle_val);
        }
    }

    // ---------------------------------------------------------------------
    // ANCHOR: keep the reference harness's bytes->API mapping so the recorded
    // PoC remains a valid seed and the ISIS3 label path (the original crash
    // region) is still exercised with the same bytes.
    // ---------------------------------------------------------------------
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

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
                // Touch the ISIS3/metadata JSON tree (same region as the
                // original crash) via metadata access, then run translate.
                char** domains = GDALGetMetadataDomainList(hSrcDS);
                if( domains )
                {
                    for( char** d = domains; *d; ++d )
                        GDALGetMetadata(hSrcDS, *d);
                    CSLDestroy(domains);
                }

                int nErr = 0;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &nErr );
                if( hOutDS )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
                VSIUnlink("/vsimem/out.tif");
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }
    CSLDestroy(papszArgv);

    VSIUnlink("/vsimem/test.tar");
    CPLPopErrorHandler();
    return 0;
}