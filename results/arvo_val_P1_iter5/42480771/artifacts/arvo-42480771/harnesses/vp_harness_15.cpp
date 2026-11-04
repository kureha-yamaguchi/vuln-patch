#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Open a buffer as a GDAL dataset via the public API (GDALOpen -> GDALOpenEx).
// This drives the GRIB driver's Open() -> ReadGribData -> ReadGrib2Record ->
// g2_getfld -> g2_unpack7 -> {simunpack,comunpack,pngunpack} -> gbits chain.
static void OpenBuffer(const char *name, const uint8_t *buf, size_t len)
{
    if (len == 0)
        return;
    VSILFILE *fp = VSIFileFromMemBuffer(
        name,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        static_cast<vsi_l_offset>(len),
        FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpen(name, GA_ReadOnly);
    if (hDS)
        GDALClose(hDS);
    CPLPopErrorHandler();

    VSIUnlink(name);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- ANCHOR: feed the PoC bytes verbatim, exactly as a raster open. ----
    // This is the faithful byte-to-API mapping that makes the recorded PoC a
    // valid seed: raw (data,size) -> vsimem file -> GDALOpen (GDALOpenEx).
    OpenBuffer("/vsimem/grib_anchor", data, size);

    // ---- EXPLORE: steer toward the PNG-packed DRS branch (idrsnum 40/41). ----
    // Make a mutated copy and rewrite any DRS Template Number (Section 5) bytes
    // that look like simple packing (0) toward PNG (40/41), without touching
    // the anchor above. We scan for GRIB2 Section 5 markers and flip the
    // 2-byte DRS template number so g2_unpack7 routes into pngunpack, which
    // calls gbits with ndpts/nbits counts unchecked against available bytes.
    if (size >= 16 && size <= (1u << 20))
    {
        uint8_t *copy = reinterpret_cast<uint8_t *>(malloc(size));
        if (copy)
        {
            memcpy(copy, data, size);

            // Choose PNG template variant (40 or 41) from a fuzz-controlled byte.
            uint16_t tmplNum = (data[size - 1] & 1) ? 41 : 40;

            // GRIB2 sections: each section begins with a 4-byte big-endian
            // length followed by a 1-byte section number. Section 5 (DRS) has
            // its 2-byte Data Representation Template Number at offset +9..+10
            // within the section. We walk sections starting after Section 0
            // (16-byte indicator "GRIB"....) if present.
            size_t pos = 0;
            if (size >= 16 &&
                copy[0] == 'G' && copy[1] == 'R' &&
                copy[2] == 'I' && copy[3] == 'B')
            {
                pos = 16;  // skip Section 0 (indicator section)
            }

            while (pos + 5 <= size)
            {
                uint32_t secLen = (static_cast<uint32_t>(copy[pos]) << 24) |
                                  (static_cast<uint32_t>(copy[pos + 1]) << 16) |
                                  (static_cast<uint32_t>(copy[pos + 2]) << 8) |
                                  (static_cast<uint32_t>(copy[pos + 3]));
                uint8_t secNum = copy[pos + 4];

                // End-of-message marker "7777"
                if (copy[pos] == '7' && copy[pos + 1] == '7' &&
                    copy[pos + 2] == '7' && copy[pos + 3] == '7')
                    break;

                if (secLen < 5 || pos + secLen > size || secLen > size)
                {
                    // Can't trust the length; try advancing by one and give up
                    // on structured walking to avoid loops.
                    break;
                }

                if (secNum == 5 && pos + 11 <= size)
                {
                    // Rewrite DRS Template Number (big-endian, offset +9..+10)
                    // to a PNG template so pngunpack is exercised.
                    copy[pos + 9]  = static_cast<uint8_t>((tmplNum >> 8) & 0xFF);
                    copy[pos + 10] = static_cast<uint8_t>(tmplNum & 0xFF);
                }

                pos += secLen;
            }

            OpenBuffer("/vsimem/grib_png", copy, size);
            free(copy);
        }
    }

    return 0;
}