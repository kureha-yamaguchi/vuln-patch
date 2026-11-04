#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

static void ensure_init()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

// Open a blob through GDAL's public API exactly like the reference harness:
// write raw bytes to an in-memory file, then GDALOpenEx it.
static void open_blob(const char *fname, const uint8_t *buf, size_t len)
{
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(const_cast<uint8_t *>(buf)),
        static_cast<vsi_l_offset>(len), FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);
    if (hDS)
    {
        // Touch band data to drive RasterIO -> LoadData -> ReadGribData path.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read one small block to force decoding.
            double v = 0.0;
            CPLErr e = GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &v, 1, 1,
                                    GDT_Float64, 0, 0);
            (void)e;
        }
        GDALClose(hDS);
    }
    VSIUnlink(fname);
}

// Patch a 16-bit big-endian value at offset off in a mutable copy.
static inline void put_be16(uint8_t *b, size_t len, size_t off, uint16_t v)
{
    if (off + 1 < len)
    {
        b[off]     = static_cast<uint8_t>((v >> 8) & 0xff);
        b[off + 1] = static_cast<uint8_t>(v & 0xff);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 1) ANCHOR: feed the PoC bytes verbatim, same mapping as reference harness.
    //    This is the direct route that the recorded PoC exercises.
    open_blob("/vsimem/grib_anchor", data, size);

    // 2) EXPLORE (H2 pngunpack): build a mutated copy of the input where we
    //    nudge GRIB2 Section 5 DRS template number towards PNG packing (40/41)
    //    and enlarge grid/ndpts-related fields, so the fuzzer can drive the
    //    g2_unpack7 -> pngunpack -> gbits branch with inconsistent counts.
    //
    //    We only mutate when the input looks like a GRIB message and is large
    //    enough; we do NOT clamp the controlling fields to safe values.
    if (size >= 40 && memcmp(data, "GRIB", 4) == 0)
    {
        uint8_t *copy = reinterpret_cast<uint8_t *>(malloc(size));
        if (copy)
        {
            memcpy(copy, data, size);

            // Use a few fuzzer-controlled bytes to decide where/how to mutate.
            // Byte at index 16 (just past Section 0, start of Section 1 len)
            // and later bytes guide the mutation so libFuzzer explores freely.
            size_t sel = static_cast<size_t>(data[size - 1]);

            // Scan for the Data Representation Section (section number 5).
            // GRIB2 section layout: 4 bytes length (BE) + 1 byte section number.
            // We walk from offset 16 (after the 16-byte Section 0) looking for
            // a section whose number byte == 5, then override the DRS template
            // number (2 bytes at offset sec+9) to a PNG value, and bump the
            // bits-per-value field if present.
            size_t pos = 16;
            int patched = 0;
            while (pos + 5 <= size && patched < 1)
            {
                uint32_t seclen = (static_cast<uint32_t>(data[pos]) << 24) |
                                  (static_cast<uint32_t>(data[pos + 1]) << 16) |
                                  (static_cast<uint32_t>(data[pos + 2]) << 8) |
                                  static_cast<uint32_t>(data[pos + 3]);
                uint8_t secnum = data[pos + 4];

                // "7777" end marker
                if (data[pos] == '7' && data[pos + 1] == '7' &&
                    data[pos + 2] == '7' && data[pos + 3] == '7')
                    break;

                if (seclen < 5 || seclen > size || pos + seclen > size)
                    break;

                if (secnum == 5)
                {
                    // DRS template number lives at bytes 9..10 of the section.
                    // Route to PNG packing (40 or 41) using a fuzz-chosen bit.
                    uint16_t drt = (sel & 1) ? 41 : 40;
                    put_be16(copy, size, pos + 9, drt);

                    // DRS Template 5.40/5.41 layout mirrors 5.0 for the first
                    // fields: reference value (4 bytes, 11..14), binary scale
                    // (2 bytes, 15..16), decimal scale (2 bytes, 17..18),
                    // number of bits (1 byte, 19). Push nbits large so gbits
                    // reads many bits per point. Give libFuzzer the full range
                    // via the selected byte.
                    if (pos + 19 < size)
                        copy[pos + 19] = data[(pos + 19 + sel) % size];
                    patched = 1;
                }
                else if (secnum == 3)
                {
                    // Section 3 grid: bump Nx/Ny (ndpts) upward to make the
                    // declared point count inconsistent with Section 7 bytes.
                    // GDT 3.0 Nx at section offset 30..33, Ny at 34..37.
                    if (pos + 37 < size)
                    {
                        uint16_t bigv =
                            static_cast<uint16_t>(0x0100 | (sel & 0xff));
                        put_be16(copy, size, pos + 32, bigv);
                        put_be16(copy, size, pos + 36, bigv);
                    }
                }

                pos += seclen;
            }

            open_blob("/vsimem/grib_h2", copy, size);
            free(copy);
        }
    }

    CPLPopErrorHandler();
    return 0;
}