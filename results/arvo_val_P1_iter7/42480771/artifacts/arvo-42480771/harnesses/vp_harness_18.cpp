#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// We deliberately drive the GRIB2 Section 3 (GDT) parser (g2_unpack3) by
// building an in-memory GRIB2 message whose Section 3 declares a grid
// definition template whose entry count exceeds the section's real bytes,
// so gbits reads past the allocated message buffer. The fuzzer owns the
// GDT number (igdtnum) and the section length fields explicitly.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_NUM_THREADS", "1");
        inited = true;
    }
}

static void put32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

static void put16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve controlling fields for the Section 3 route.
    // Keep a small minimum so we have bytes to splice.
    if (size < 8)
        return 0;

    // Fields the fuzzer owns (given the WHOLE range — no clamping):
    uint16_t igdtnum = (uint16_t)((data[0] << 8) | data[1]); // GDT number (3.N)
    uint32_t ndpts   = ((uint32_t)data[2] << 24) |
                       ((uint32_t)data[3] << 16) |
                       ((uint32_t)data[4] << 8)  |
                       ((uint32_t)data[5]);                   // number of grid pts
    uint8_t  sec3len_lo = data[6]; // low byte knob for declared section 3 length
    uint8_t  numoct = data[7];     // "number of octets for optional list" field

    // The remainder is the payload we splice into the Section 3 template body
    // (and tail) so the fuzzer's mutations flow into the parsed template bytes.
    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // ---- Build a minimal GRIB2 message ----------------------------------
    // Layout:
    //   Section 0 (16 bytes): "GRIB" <rsvd2> discipline edition totallen(8)
    //   Section 1 (21 bytes)
    //   Section 3 (variable): the target. Short length but template number
    //                         implying many entries.
    //   Section 5 (minimal, DRT 5.0)
    //   Section 6 (minimal, no bitmap)
    //   Section 7 (minimal)
    //   Section 8 ("7777")
    //
    // We want g2_getfld -> g2_unpack3 to read igdstmpl entries whose count is
    // derived from the GDT table for igdtnum, past the real Section 3 bytes.

    // Section 3 body region: fuzzer supplies template bytes.
    // Declared sec3 length taken partly from fuzz: a deliberately-short length
    // so that the implied template length exceeds it.
    size_t sec3_body = payloadLen;
    if (sec3_body > 512)
        sec3_body = 512; // keep per-input work small/fast

    // Fixed section 3 header is 14 bytes before template entries begin:
    //  [0..3]  length
    //  [4]     section number (3)
    //  [5]     source of grid definition (0)
    //  [6..9]  number of data points (ndpts)
    //  [10]    number of octets for optional list of numbers
    //  [11]    interpretation of list
    //  [12..13] grid definition template number
    //  [14..]   grid definition template entries
    const size_t SEC3_HDR = 14;

    // Compose a declared Section 3 length that is short relative to what the
    // template number implies. Mix a fuzzer byte in to vary it across the range.
    uint32_t declaredSec3Len =
        (uint32_t)SEC3_HDR + (uint32_t)(sec3_body) ;
    // Allow the fuzzer to shrink/grow the declared length arbitrarily.
    declaredSec3Len = (declaredSec3Len & 0xFFFFFF00u) | (uint32_t)sec3len_lo;

    size_t sec0 = 16;
    size_t sec1 = 21;
    size_t sec3 = SEC3_HDR + sec3_body;
    size_t sec5 = 21;  // DRT 5.0 minimal
    size_t sec6 = 6;   // no bitmap
    size_t sec7 = 5;   // minimal data section (will be tiny)
    size_t sec8 = 4;   // "7777"

    size_t total = sec0 + sec1 + sec3 + sec5 + sec6 + sec7 + sec8;

    unsigned char *msg = (unsigned char *)VSIMalloc(total);
    if (!msg)
        return 0;
    memset(msg, 0, total);

    unsigned char *p = msg;

    // ---- Section 0 ----
    p[0] = 'G'; p[1] = 'R'; p[2] = 'I'; p[3] = 'B';
    p[4] = 0; p[5] = 0;       // reserved
    p[6] = 0;                 // discipline
    p[7] = 2;                 // GRIB edition 2
    put32(p + 8, 0);          // total length high word (0)
    put32(p + 12, (uint32_t)total);
    p += sec0;

    // ---- Section 1 (Identification) ----
    put32(p, (uint32_t)sec1); // length
    p[4] = 1;                 // section number
    // remaining identification fields left as zeros
    p += sec1;

    // ---- Section 3 (Grid Definition) — the TARGET ----
    {
        unsigned char *s3 = p;
        put32(s3, declaredSec3Len);  // declared length (fuzzer-controlled)
        s3[4] = 3;                   // section number
        s3[5] = 0;                   // source of grid definition
        put32(s3 + 6, ndpts);        // number of data points (fuzzer-owned)
        s3[10] = numoct;             // number of octets for optional list
        s3[11] = 0;                  // interpretation of list
        put16(s3 + 12, igdtnum);     // grid definition template number (fuzzer)

        // Splice the fuzz payload into the template entry area.
        size_t copyN = sec3_body;
        if (copyN > payloadLen)
            copyN = payloadLen;
        if (copyN)
            memcpy(s3 + SEC3_HDR, payload, copyN);

        p += sec3;
    }

    // ---- Section 5 (Data Representation), DRT 5.0 simple packing ----
    {
        unsigned char *s5 = p;
        put32(s5, (uint32_t)sec5); // length
        s5[4] = 5;                 // section number
        put32(s5 + 5, ndpts);      // number of data points
        put16(s5 + 9, 0);          // data representation template number = 0
        // template 5.0 entries: ref value(4), bin scale(2), dec scale(2),
        // nbits(1), type(1) -> occupy s5[11..]
        put32(s5 + 11, 0);         // reference value (IEEE)
        put16(s5 + 15, 0);         // binary scale factor
        put16(s5 + 17, 0);         // decimal scale factor
        s5[19] = 8;                // number of bits per value
        s5[20] = 0;                // type of original field values
        p += sec5;
    }

    // ---- Section 6 (Bitmap) — no bitmap ----
    {
        unsigned char *s6 = p;
        put32(s6, (uint32_t)sec6);
        s6[4] = 6;      // section number
        s6[5] = 255;    // no bitmap present
        p += sec6;
    }

    // ---- Section 7 (Data) — minimal ----
    {
        unsigned char *s7 = p;
        put32(s7, (uint32_t)sec7);
        s7[4] = 7;      // section number
        p += sec7;
    }

    // ---- Section 8 (End) ----
    {
        p[0] = '7'; p[1] = '7'; p[2] = '7'; p[3] = '7';
        p += sec8;
    }

    // ---- Hand the message to GDAL via an in-memory file ----
    const char *fname = "/vsimem/grib_s3_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(fname, msg, (vsi_l_offset)total, FALSE);
    if (!fp)
    {
        VSIFree(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        fname,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers,
        nullptr,
        nullptr);

    if (hDS)
    {
        // Drive band reads too, to exercise LoadData path into the same
        // decode chain for any bands that were created.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                (int64_t)nXSize * nYSize <= 4096)
            {
                size_t n = (size_t)nXSize * (size_t)nYSize;
                double *buf = (double *)VSIMalloc(n * sizeof(double));
                if (buf)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, nYSize,
                                 buf, nXSize, nYSize, GDT_Float64, 0, 0);
                    VSIFree(buf);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(fname);
    VSIFree(msg);

    return 0;
}