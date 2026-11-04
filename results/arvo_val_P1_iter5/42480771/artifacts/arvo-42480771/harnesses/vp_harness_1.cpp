#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// We drive the GRIB2 driver through GDALOpenEx, exactly the public route the
// recorded PoC used (GDALOpen -> GDALOpenEx -> GRIBDataset::Open ->
// ReadGrib2Record -> ... -> g2_unpack7 -> {simunpack,pngunpack} -> gbits).
//
// This harness is assigned H2 (pngunpack). The original PoC used simple packing
// (DRS template 5.0, idrsnum==0). To steer execution into the PNG branch of
// g2_unpack7 (idrsnum==40 or 41) while still re-finding the root cause
// (ndpts/nbits inconsistent with the actual Section 7 byte count), we build a
// GRIB2 edition-2 container here with:
//   - Section 3: a large grid (large Nx*Ny => large ndpts),
//   - Section 5: DRS template 5.40 (PNG) carrying nbits/ndpts fields,
//   - Section 7: a (possibly truncated / malformed) PNG stream.
// The controlling fields (ndpts via grid dims, nbits, idrsnum, Section 7 length)
// are carved from the fuzz bytes and NOT clamped to safe values, so libFuzzer
// can violate the "declared count matches available data" assumption on the
// PNG code path.
//
// We also let the fuzzer's mutations of the raw PoC flow through unchanged:
// if the carved container is rejected before reaching the GRIB branch, the
// PoC bytes themselves (as the mutated seed) still open the simple-packing
// route, keeping the original anchor alive.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        // During fuzzing GRIB Identify is bypassed; register all drivers.
        GDALAllRegister();
        inited = true;
    }
}

// Append a big-endian integer of nbytes to a growing buffer.
static void put_be(std::string_view, ...) = delete;  // guard: use helper below

static void appendBE(unsigned char *buf, size_t &len, uint64_t v, int nbytes)
{
    for (int i = nbytes - 1; i >= 0; --i)
        buf[len++] = (unsigned char)((v >> (8 * i)) & 0xFF);
}

// Build a GRIB2 message into out[] (capacity large). Returns total length.
// ndpts/nbits/idrsnum/sec7payload are controlled by the fuzzer.
static size_t BuildGribPng(unsigned char *out, size_t cap,
                           uint32_t nx, uint32_t ny,
                           uint16_t idrsnum, uint32_t nbits,
                           uint32_t ndpts_override, bool useOverride,
                           const uint8_t *payload, size_t payloadLen)
{
    size_t len = 0;

    // --- Section 0 (Indicator Section), 16 bytes ---
    out[len++] = 'G'; out[len++] = 'R'; out[len++] = 'I'; out[len++] = 'B';
    out[len++] = 0;            // reserved
    out[len++] = 0;            // reserved
    out[len++] = 0;            // discipline
    out[len++] = 2;            // edition 2
    // total message length (8 bytes) -- fill in later
    size_t totalLenPos = len;
    appendBE(out, len, 0, 8);

    // --- Section 1 (Identification), length 21 ---
    {
        size_t s1 = len;
        appendBE(out, len, 21, 4);   // length
        out[len++] = 1;              // section number
        appendBE(out, len, 0, 2);    // centre
        appendBE(out, len, 0, 2);    // subcentre
        out[len++] = 0;              // master tables version
        out[len++] = 0;              // local tables version
        out[len++] = 0;              // significance of ref time
        appendBE(out, len, 2024, 2); // year
        out[len++] = 1;              // month
        out[len++] = 1;              // day
        out[len++] = 0;              // hour
        out[len++] = 0;              // minute
        out[len++] = 0;              // second
        out[len++] = 0;              // production status
        out[len++] = 0;              // type of data
        (void)s1;
    }

    // --- Section 3 (Grid Definition), template 3.0 (lat/lon), length 72 ---
    // ndpts derived from Nx*Ny.
    {
        appendBE(out, len, 72, 4);   // length
        out[len++] = 3;              // section number
        out[len++] = 0;              // source of grid definition
        appendBE(out, len, (uint64_t)nx * (uint64_t)ny, 4); // number of data points
        out[len++] = 0;              // num octets for optional list
        out[len++] = 0;              // interpretation of list
        appendBE(out, len, 0, 2);    // grid definition template number = 0
        // Template 3.0 body (lat/lon), we only need Nx, Ny to be set sensibly.
        out[len++] = 6;              // shape of earth
        out[len++] = 0;              // scale factor radius
        appendBE(out, len, 0, 4);    // scaled value radius
        out[len++] = 0;              // scale factor major
        appendBE(out, len, 0, 4);    // scaled value major
        out[len++] = 0;              // scale factor minor
        appendBE(out, len, 0, 4);    // scaled value minor
        appendBE(out, len, nx, 4);   // Nx
        appendBE(out, len, ny, 4);   // Ny
        appendBE(out, len, 0, 4);    // basic angle
        appendBE(out, len, 0, 4);    // subdivisions
        appendBE(out, len, 0, 4);    // La1
        appendBE(out, len, 0, 4);    // Lo1
        out[len++] = 0;              // resolution/component flags
        appendBE(out, len, 0, 4);    // La2
        appendBE(out, len, 0, 4);    // Lo2
        appendBE(out, len, 1, 4);    // Di
        appendBE(out, len, 1, 4);    // Dj
        out[len++] = 0;              // scanning mode
    }

    // --- Section 4 (Product Definition), template 4.0, length 34 ---
    {
        appendBE(out, len, 34, 4);   // length
        out[len++] = 4;              // section number
        appendBE(out, len, 0, 2);    // num coordinate values
        appendBE(out, len, 0, 2);    // product definition template number = 0
        // Template 4.0 body (25 octets)
        out[len++] = 0;              // param category
        out[len++] = 0;              // param number
        out[len++] = 0;              // type of generating process
        out[len++] = 0;              // background generating process
        out[len++] = 0;              // analysis/forecast gen process
        appendBE(out, len, 0, 2);    // hours after ref time
        out[len++] = 0;              // minutes after ref time
        out[len++] = 1;              // indicator of unit of time range
        appendBE(out, len, 0, 4);    // forecast time
        out[len++] = 1;              // type of first fixed surface
        out[len++] = 0;              // scale factor first surface
        appendBE(out, len, 0, 4);    // scaled value first surface
        out[len++] = 255;            // type of second fixed surface
        out[len++] = 0;              // scale factor second surface
        appendBE(out, len, 0, 4);    // scaled value second surface
    }

    // --- Section 5 (Data Representation), DRS template 5.40 (PNG) ---
    // Template 5.40 body: reference value (4), binary scale (2),
    // decimal scale (2), number of bits (1), type of orig field (1).
    uint32_t ndpts = useOverride ? ndpts_override : (uint32_t)((uint64_t)nx * ny);
    {
        appendBE(out, len, 21, 4);   // length
        out[len++] = 5;              // section number
        appendBE(out, len, ndpts, 4);// number of data points -- the key count
        appendBE(out, len, idrsnum, 2); // data representation template number
        // Template body:
        appendBE(out, len, 0, 4);    // reference value (IEEE float bits)
        appendBE(out, len, 0, 2);    // binary scale factor
        appendBE(out, len, 0, 2);    // decimal scale factor
        out[len++] = (unsigned char)(nbits & 0xFF); // number of bits per value
        out[len++] = 0;              // type of original field values
    }

    // --- Section 6 (Bit Map), indicator 255 => no bitmap, length 6 ---
    {
        appendBE(out, len, 6, 4);    // length
        out[len++] = 6;              // section number
        out[len++] = 255;            // bitmap indicator: no bitmap
    }

    // --- Section 7 (Data Section) carrying the (PNG / fuzzed) payload ---
    {
        size_t s7len = 5 + payloadLen;
        appendBE(out, len, (uint64_t)s7len, 4); // length
        out[len++] = 7;              // section number
        if (payloadLen > 0 && len + payloadLen <= cap - 4)
        {
            memcpy(out + len, payload, payloadLen);
            len += payloadLen;
        }
    }

    // --- Section 8 (End Section) "7777" ---
    out[len++] = '7'; out[len++] = '7'; out[len++] = '7'; out[len++] = '7';

    // Fill in total message length.
    {
        uint64_t total = len;
        for (int i = 0; i < 8; ++i)
            out[totalLenPos + i] = (unsigned char)((total >> (8 * (7 - i))) & 0xFF);
    }

    return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *memName = "/vsimem/grib_png_test.grib2";

    // --- Route A (anchor): feed the raw fuzz bytes straight to the GRIB
    // driver, same bytes-to-API mapping as the reference harness, so the
    // recorded PoC (simple packing) still opens its original route. ---
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            memName,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if (fp)
        {
            VSIFCloseL(fp);
            GDALDatasetH hDS = GDALOpenEx(memName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                          nullptr, nullptr, nullptr);
            if (hDS)
            {
                // Touch band data to drive LoadData / RasterIO paths too.
                int nBands = GDALGetRasterCount(hDS);
                for (int b = 1; b <= nBands && b <= 4; ++b)
                {
                    GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
                    if (!hB) continue;
                    int bx = GDALGetRasterBandXSize(hB);
                    int by = GDALGetRasterBandYSize(hB);
                    if (bx > 0 && by > 0 && (int64_t)bx * by < (int64_t)(1 << 20))
                    {
                        void *buf = VSIMalloc((size_t)bx * by * sizeof(double));
                        if (buf)
                        {
                            GDALRasterIO(hB, GF_Read, 0, 0, bx, by, buf,
                                         bx, by, GDT_Float64, 0, 0);
                            VSIFree(buf);
                        }
                    }
                }
                GDALClose(hDS);
            }
            VSIUnlink(memName);
        }
    }

    // --- Route B (H2 exploration): synthesise a PNG-packed GRIB2 container
    // with fuzzer-controlled count fields, pushing the PNG branch of
    // g2_unpack7 -> pngunpack -> gbits toward an ndpts/nbits that is
    // inconsistent with the actual Section 7 payload length. ---
    if (size >= 11)
    {
        // Carve controlling fields; DO NOT clamp into "safe" ranges.
        uint32_t nx = ((uint32_t)data[0] << 8) | data[1];
        uint32_t ny = ((uint32_t)data[2] << 8) | data[3];
        uint16_t idrsnum_sel = data[4] & 0x01;          // 0 -> 40, 1 -> 41
        uint16_t idrsnum = idrsnum_sel ? 41 : 40;
        uint32_t nbits = data[5];                        // 0..255 per-point bits
        bool useOverride = (data[6] & 0x80) != 0;
        uint32_t ndpts_override = ((uint32_t)data[7] << 24) |
                                  ((uint32_t)data[8] << 16) |
                                  ((uint32_t)data[9] << 8) |
                                  (uint32_t)data[10];

        const uint8_t *payload = data + 11;
        size_t payloadLen = size - 11;

        // Keep container build bounded.
        static const size_t CAP = 1 << 16;
        unsigned char *buf = (unsigned char *)malloc(CAP);
        if (buf)
        {
            if (payloadLen > CAP - 512)
                payloadLen = CAP - 512;

            size_t mlen = BuildGribPng(buf, CAP, nx, ny, idrsnum, nbits,
                                       ndpts_override, useOverride,
                                       payload, payloadLen);

            if (mlen > 0 && mlen < CAP)
            {
                const char *memName2 = "/vsimem/grib_png_built.grib2";
                VSILFILE *fp2 = VSIFileFromMemBuffer(
                    memName2, reinterpret_cast<GByte *>(buf),
                    static_cast<vsi_l_offset>(mlen), FALSE);
                if (fp2)
                {
                    VSIFCloseL(fp2);
                    GDALDatasetH hDS2 = GDALOpenEx(
                        memName2, GDAL_OF_RASTER | GDAL_OF_READONLY,
                        nullptr, nullptr, nullptr);
                    if (hDS2)
                    {
                        int nB = GDALGetRasterCount(hDS2);
                        for (int b = 1; b <= nB && b <= 2; ++b)
                        {
                            GDALRasterBandH hB = GDALGetRasterBand(hDS2, b);
                            if (!hB) continue;
                            int bx = GDALGetRasterBandXSize(hB);
                            int by = GDALGetRasterBandYSize(hB);
                            if (bx > 0 && by > 0 &&
                                (int64_t)bx * by < (int64_t)(1 << 20))
                            {
                                void *rb = VSIMalloc((size_t)bx * by * sizeof(double));
                                if (rb)
                                {
                                    GDALRasterIO(hB, GF_Read, 0, 0, bx, by, rb,
                                                 bx, by, GDT_Float64, 0, 0);
                                    VSIFree(rb);
                                }
                            }
                        }
                        GDALClose(hDS2);
                    }
                    VSIUnlink(memName2);
                }
            }
            free(buf);
        }
    }

    CPLPopErrorHandler();
    return 0;
}